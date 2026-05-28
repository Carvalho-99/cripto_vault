"""
Decryptor Corporativo — Restaura pasta criptografada pelo protetor.exe.
Resultado: arquivos de volta ao original, arquivos .vault removidos.
Requer: privada.pem na mesma pasta do exe.
"""

import sys, struct
from pathlib import Path
from typing import Optional

if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except AttributeError:
        pass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives import hashes, serialization

try:
    from rich.console import Console
    from rich.progress import Progress, BarColumn, TextColumn, TimeRemainingColumn
    from rich.panel import Panel
    from rich.prompt import Prompt
    RICH = True
except ImportError:
    RICH = False

EXTENSAO      = ".vault"
MAGIC_BYTES   = b"CORPV1\x00\x00"
VERSAO        = 1
NONCE_SIZE    = 12
SALT_SIZE     = 32
CHAVE_CIFRADA = "CHAVE_CIFRADA.bin"
MAGIC_CHAVE   = b"VAULTKEY"

console = Console(highlight=False) if RICH else None

def log(msg, tipo="info"):
    cores = {"ok": "[green]OK[/green]", "erro": "[red]ERRO[/red]", "aviso": "[yellow]![/yellow]"}
    if RICH:
        console.print(f"{cores.get(tipo,'')} {msg}")
    else:
        print(msg)

def pasta_exe():
    if getattr(sys, "frozen", False):
        return Path(sys.executable).parent
    return Path(__file__).parent

def _aad(nonce, salt):
    return MAGIC_BYTES + bytes([VERSAO]) + nonce + salt

def recuperar_chave_aes(pasta: Path, priv_path: Path) -> bytes:
    bin_path = pasta / CHAVE_CIFRADA
    if not bin_path.exists():
        raise FileNotFoundError(f"CHAVE_CIFRADA.bin nao encontrada em: {pasta}")
    with open(bin_path, "rb") as f:
        magic = f.read(8); cifrada = f.read()
    if magic != MAGIC_CHAVE:
        raise ValueError("CHAVE_CIFRADA.bin invalida.")
    with open(priv_path, "rb") as f:
        priv = serialization.load_pem_private_key(f.read(), password=None)
    return priv.decrypt(cifrada, asym_padding.OAEP(
        mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(), label=None))

def descriptografar_arquivo(origem: Path, aes_key: bytes) -> Path:
    with open(origem, "rb") as f:
        magic = f.read(8); versao = f.read(1)[0]
        nonce = f.read(NONCE_SIZE); salt = f.read(SALT_SIZE); ciphertext = f.read()
    if magic != MAGIC_BYTES:
        raise ValueError(f"Formato invalido: {origem.name}")
    plaintext     = AESGCM(aes_key).decrypt(nonce, ciphertext, _aad(nonce, salt))
    nome_len      = struct.unpack("<H", plaintext[:2])[0]
    nome_original = plaintext[2:2 + nome_len].decode("utf-8")
    conteudo      = plaintext[2 + nome_len + 8:]
    saida         = origem.parent / nome_original
    contador      = 0
    while saida.exists():
        contador += 1
        base = Path(nome_original)
        saida = origem.parent / f"{base.stem}_{contador}{base.suffix}"
    saida.write_bytes(conteudo)
    origem.unlink()  # remove o .vault após restaurar
    return saida

def menu():
    priv_path = pasta_exe() / "privada.pem"

    console.clear()
    console.print(Panel(
        "[bold white]DECRYPTOR CORPORATIVO[/bold white]\n"
        "[dim]Restaura pasta criptografada pelo protetor.exe[/dim]",
        border_style="yellow", expand=False))
    console.print()

    if not priv_path.exists():
        console.print("[red]ERRO: privada.pem nao encontrada na pasta do programa.[/red]")
        input("\nPressione Enter para fechar...")
        return

    console.print("[green]Chave privada carregada.[/green]\n")
    console.print("[dim]Cole o caminho da pasta que deseja restaurar.[/dim]\n")

    caminho_str = Prompt.ask("[cyan]Caminho da pasta[/cyan]").strip().strip('"')
    pasta = Path(caminho_str)

    if not pasta.exists() or not pasta.is_dir():
        log(f"Pasta nao encontrada: {pasta}", "erro")
        input("\nPressione Enter para fechar...")
        return

    # Recupera chave AES
    try:
        aes_key = recuperar_chave_aes(pasta, priv_path)
        log("Chave desbloqueada com sucesso.", "ok")
    except Exception as e:
        log(f"Falha ao desbloquear chave: {e}", "erro")
        input("\nPressione Enter para fechar...")
        return

    arquivos = list(pasta.rglob(f"*{EXTENSAO}"))
    if not arquivos:
        log("Nenhum arquivo .vault encontrado.", "aviso")
        input("\nPressione Enter para fechar...")
        return

    ok = erros = 0
    console.print()
    with Progress(TextColumn("[progress.description]{task.description}"),
                  BarColumn(), TextColumn("{task.completed}/{task.total}"),
                  TimeRemainingColumn(), console=console) as prog:
        task = prog.add_task("Restaurando...", total=len(arquivos))
        for arq in arquivos:
            try:
                descriptografar_arquivo(arq, aes_key)
                ok += 1
            except Exception as e:
                log(f"Erro em {arq.name}: {e}", "erro")
                erros += 1
            prog.advance(task)

    del aes_key

    # Remove CHAVE_CIFRADA.bin após restaurar tudo
    chave_bin = pasta / CHAVE_CIFRADA
    if chave_bin.exists():
        chave_bin.unlink()

    console.print()
    log(f"Concluido — {ok} arquivo(s) restaurado(s), {erros} erro(s)", "ok")
    console.print()
    console.print(Panel(
        f"[bold white]Pasta restaurada:[/bold white] {pasta}\n\n"
        "[dim]Todos os arquivos originais foram recuperados.\n"
        "Os arquivos .vault foram removidos automaticamente.[/dim]",
        border_style="green"))

    input("\nPressione Enter para fechar...")

if __name__ == "__main__":
    try:
        menu()
    except KeyboardInterrupt:
        pass
    except Exception as e:
        if RICH: console.print(f"\n[red]Erro: {e}[/red]")
        else: print(f"Erro: {e}")
        input("\nPressione Enter para fechar...")

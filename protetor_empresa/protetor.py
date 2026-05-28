"""
Protetor Corporativo — Criptografa uma pasta inteira.
Resultado: arquivos originais substituídos por .vault (irreconhecíveis).
Para restaurar: usar decryptor.exe + privada.pem
"""

import os, sys, time, struct, secrets
from pathlib import Path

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
    from rich.prompt import Prompt, Confirm
    RICH = True
except ImportError:
    RICH = False

EXTENSAO      = ".vault"
MAGIC_BYTES   = b"CORPV1\x00\x00"
VERSAO        = 1
NONCE_SIZE    = 12
SALT_SIZE     = 32
KEY_SIZE      = 32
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

def _apagar_seguro(path: Path):
    size = path.stat().st_size
    with open(path, "r+b") as f:
        for _ in range(3):
            f.seek(0); f.write(secrets.token_bytes(size)); f.flush(); os.fsync(f.fileno())
    path.unlink()

def criptografar_arquivo(origem: Path, aes_key: bytes):
    destino    = origem.with_suffix(origem.suffix + EXTENSAO)
    nome_bytes = origem.name.encode("utf-8")
    plaintext  = struct.pack("<H", len(nome_bytes)) + nome_bytes + struct.pack("<Q", int(time.time())) + origem.read_bytes()
    nonce      = secrets.token_bytes(NONCE_SIZE)
    salt       = secrets.token_bytes(SALT_SIZE)
    ciphertext = AESGCM(aes_key).encrypt(nonce, plaintext, _aad(nonce, salt))
    with open(destino, "wb") as f:
        f.write(MAGIC_BYTES); f.write(bytes([VERSAO])); f.write(nonce); f.write(salt); f.write(ciphertext)
    _apagar_seguro(origem)

def bloquear_chave(aes_key: bytes, pasta: Path, pub_path: Path):
    with open(pub_path, "rb") as f:
        pub = serialization.load_pem_public_key(f.read())
    cifrada = pub.encrypt(aes_key, asym_padding.OAEP(
        mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(), label=None))
    with open(pasta / CHAVE_CIFRADA, "wb") as f:
        f.write(MAGIC_CHAVE); f.write(cifrada)

def menu():
    pub_path = pasta_exe() / "publica.pem"

    console.clear()
    console.print(Panel(
        "[bold white]PROTETOR CORPORATIVO[/bold white]\n"
        "[dim]Criptografa pasta — so decryptor.exe pode restaurar[/dim]",
        border_style="cyan", expand=False))
    console.print()

    if not pub_path.exists():
        console.print("[red]ERRO: publica.pem nao encontrada na pasta do programa.[/red]")
        input("\nPressione Enter para fechar...")
        return

    console.print("[green]Chave publica carregada.[/green]\n")
    console.print("[dim]Cole o caminho da pasta que deseja criptografar.[/dim]")
    console.print("[dim]Todos os arquivos serao substituidos por versoes .vault irreconheciveis.[/dim]\n")

    caminho_str = Prompt.ask("[cyan]Caminho da pasta[/cyan]").strip().strip('"')
    pasta = Path(caminho_str)

    if not pasta.exists() or not pasta.is_dir():
        log(f"Pasta nao encontrada: {pasta}", "erro")
        input("\nPressione Enter para fechar...")
        return

    IGNORAR = {"publica.pem", "privada.pem", CHAVE_CIFRADA,
               "desktop.ini", "thumbs.db", "thumbs.db:encryptable",
               ".ds_store", "ntuser.dat"}

    arquivos = [
        p for p in pasta.rglob("*")
        if p.is_file()
        and p.suffix != EXTENSAO
        and p.name.lower() not in IGNORAR
        and not p.name.startswith("~$")   # arquivos temporários Office
    ]

    if not arquivos:
        log("Nenhum arquivo encontrado na pasta.", "aviso")
        input("\nPressione Enter para fechar...")
        return

    console.print(f"\n  [white]{len(arquivos)} arquivo(s) encontrado(s)[/white]\n")
    console.print(Panel(
        "[bold yellow]ATENCAO[/bold yellow]\n"
        f"Os [bold]{len(arquivos)} arquivo(s)[/bold] originais serao substituidos pelos arquivos criptografados.\n"
        "So sera possivel restaurar usando [bold]decryptor.exe + privada.pem[/bold].",
        border_style="yellow"))

    if not Confirm.ask("\n[yellow]Confirmar criptografia?[/yellow]", default=False):
        log("Cancelado.", "aviso")
        input("\nPressione Enter para fechar...")
        return

    aes_key = secrets.token_bytes(KEY_SIZE)
    ok = erros = 0

    console.print()
    with Progress(TextColumn("[progress.description]{task.description}"),
                  BarColumn(), TextColumn("{task.completed}/{task.total}"),
                  TimeRemainingColumn(), console=console) as prog:
        task = prog.add_task("Criptografando...", total=len(arquivos))
        for arq in arquivos:
            try:
                criptografar_arquivo(arq, aes_key)
                ok += 1
            except Exception as e:
                log(f"Erro em {arq.name}: {e}", "erro")
                erros += 1
            prog.advance(task)

    bloquear_chave(aes_key, pasta, pub_path)
    del aes_key

    console.print()
    log(f"Concluido — {ok} arquivo(s) protegido(s), {erros} erro(s)", "ok")
    console.print()
    console.print(Panel(
        f"[bold white]Pasta protegida:[/bold white] {pasta}\n\n"
        "[dim]O arquivo [bold]CHAVE_CIFRADA.bin[/bold] foi gerado dentro da pasta.\n"
        "Mantenha-o junto com os arquivos .vault para poder descriptografar depois.[/dim]",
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

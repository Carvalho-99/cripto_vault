"""
CriptoVault - Criptografia de arquivos e pastas com AES-256-GCM
Duplo clique para abrir o menu interativo.
"""

import os
import sys
import time
import hashlib
import secrets
import argparse
import struct
from pathlib import Path
from datetime import datetime
from typing import Optional

if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except AttributeError:
        pass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.backends import default_backend

try:
    from rich.console import Console
    from rich.progress import Progress, BarColumn, TextColumn, TimeRemainingColumn
    from rich.table import Table
    from rich.panel import Panel
    from rich.prompt import Prompt, Confirm
    from rich.rule import Rule
    RICH = True
except ImportError:
    RICH = False

# ─── Constantes ───────────────────────────────────────────────────────────────

EXTENSAO       = ".vault"
MAGIC_BYTES    = b"VAULTV1\x00"
VERSAO_FORMATO = 1
NONCE_SIZE     = 12
SALT_SIZE      = 32
KEY_SIZE       = 32

console = Console(highlight=False) if RICH else None


# ─── Output ───────────────────────────────────────────────────────────────────

def log(msg: str, tipo: str = "info"):
    labels = {"info": "[cyan]i[/cyan]", "ok": "[green]OK[/green]",
              "erro": "[red]ERRO[/red]", "aviso": "[yellow]AVISO[/yellow]"}
    if RICH:
        console.print(f"{labels.get(tipo, '')} {msg}")
    else:
        print(f"[{tipo.upper()}] {msg}")

def fatal(msg: str):
    log(msg, "erro")
    sys.exit(1)

def pausar():
    input("\nPressione Enter para continuar...")


# ─── Chaves ───────────────────────────────────────────────────────────────────

def gerar_chave(destino: str = "chave.key") -> Path:
    caminho = Path(destino)
    if caminho.exists():
        if RICH:
            ok = Confirm.ask(f"[yellow]Arquivo '{destino}' ja existe. Sobrescrever?[/yellow]")
        else:
            ok = input(f"Arquivo '{destino}' ja existe. Sobrescrever? (s/N): ").lower() == "s"
        if not ok:
            log("Operacao cancelada.", "aviso")
            return caminho

    chave    = secrets.token_bytes(KEY_SIZE)
    checksum = hashlib.sha256(chave).digest()

    with open(caminho, "wb") as f:
        f.write(b"KEYFILE1")
        f.write(bytes([VERSAO_FORMATO]))
        f.write(chave)
        f.write(checksum)

    try:
        caminho.chmod(0o600)
    except Exception:
        pass

    log(f"Chave gerada: [bold]{caminho.resolve()}[/bold]", "ok")
    log("Guarde este arquivo em local seguro. Sem ele os dados sao irrecuperaveis.", "aviso")
    return caminho


def carregar_chave(caminho_chave: str) -> bytes:
    path = Path(caminho_chave)
    if not path.exists():
        fatal(f"Arquivo de chave nao encontrado: {caminho_chave}")

    with open(path, "rb") as f:
        magic = f.read(8)
        if magic != b"KEYFILE1":
            fatal("Arquivo de chave invalido ou corrompido.")
        f.read(1)
        chave               = f.read(KEY_SIZE)
        checksum_armazenado = f.read(32)

    if not secrets.compare_digest(hashlib.sha256(chave).digest(), checksum_armazenado):
        fatal("Chave corrompida! O checksum nao confere.")

    return chave


# ─── Formato .vault ───────────────────────────────────────────────────────────

def _aad(nonce: bytes, salt: bytes) -> bytes:
    return MAGIC_BYTES + bytes([VERSAO_FORMATO]) + nonce + salt


def criptografar_arquivo(origem: Path, chave: bytes,
                         destino: Optional[Path] = None,
                         apagar_original: bool = False) -> Path:
    if destino is None:
        destino = origem.with_suffix(origem.suffix + EXTENSAO)

    if destino.exists():
        log(f"Ja existe, pulando: {destino.name}", "aviso")
        return destino

    nonce      = secrets.token_bytes(NONCE_SIZE)
    salt       = secrets.token_bytes(SALT_SIZE)
    nome_bytes = origem.name.encode("utf-8")
    plaintext  = (struct.pack("<H", len(nome_bytes)) + nome_bytes +
                  struct.pack("<Q", int(time.time())) + origem.read_bytes())

    ciphertext = AESGCM(chave).encrypt(nonce, plaintext, _aad(nonce, salt))

    with open(destino, "wb") as f:
        f.write(MAGIC_BYTES)
        f.write(bytes([VERSAO_FORMATO]))
        f.write(nonce)
        f.write(salt)
        f.write(ciphertext)

    if apagar_original:
        _apagar_seguro(origem)

    return destino


def descriptografar_arquivo(origem: Path, chave: bytes,
                             dir_destino: Optional[Path] = None) -> Path:
    if origem.suffix != EXTENSAO:
        fatal(f"Arquivo nao tem extensao {EXTENSAO}: {origem}")

    with open(origem, "rb") as f:
        magic      = f.read(8)
        versao     = f.read(1)[0]
        nonce      = f.read(NONCE_SIZE)
        salt       = f.read(SALT_SIZE)
        ciphertext = f.read()

    if magic != MAGIC_BYTES:
        fatal(f"Arquivo invalido ou nao e um .vault: {origem}")
    if versao != VERSAO_FORMATO:
        fatal(f"Versao de formato incompativel: {versao}")

    try:
        plaintext = AESGCM(chave).decrypt(nonce, ciphertext, _aad(nonce, salt))
    except Exception:
        fatal(f"Falha na autenticacao de '{origem.name}'.\n  Chave errada ou arquivo corrompido.")

    nome_len      = struct.unpack("<H", plaintext[:2])[0]
    nome_original = plaintext[2:2 + nome_len].decode("utf-8")
    conteudo      = plaintext[2 + nome_len + 8:]

    if dir_destino is None:
        dir_destino = origem.parent

    saida    = dir_destino / nome_original
    contador = 0
    while saida.exists():
        contador += 1
        saida = dir_destino / f"{Path(nome_original).stem}_{contador}{Path(nome_original).suffix}"

    saida.write_bytes(conteudo)
    return saida


def _apagar_seguro(path: Path, passes: int = 3):
    size = path.stat().st_size
    with open(path, "r+b") as f:
        for _ in range(passes):
            f.seek(0)
            f.write(secrets.token_bytes(size))
            f.flush()
            os.fsync(f.fileno())
    path.unlink()


# ─── Operacoes em pasta ───────────────────────────────────────────────────────

def criptografar_pasta(pasta: Path, chave: bytes,
                       apagar_originais: bool = False,
                       recursivo: bool = True) -> dict:
    arquivos = [
        p for p in (pasta.rglob("*") if recursivo else pasta.glob("*"))
        if p.is_file() and p.suffix != EXTENSAO and p.name != "chave.key"
    ]
    stats = {"ok": 0, "erros": 0}

    if not arquivos:
        log("Nenhum arquivo para criptografar.", "aviso")
        return stats

    if RICH:
        with Progress(TextColumn("[progress.description]{task.description}"),
                      BarColumn(), TextColumn("{task.completed}/{task.total}"),
                      TimeRemainingColumn(), console=console) as prog:
            task = prog.add_task("Criptografando...", total=len(arquivos))
            for arq in arquivos:
                try:
                    criptografar_arquivo(arq, chave, apagar_original=apagar_originais)
                    stats["ok"] += 1
                except Exception as e:
                    log(f"Erro em {arq.name}: {e}", "erro")
                    stats["erros"] += 1
                prog.advance(task)
    else:
        for arq in arquivos:
            try:
                criptografar_arquivo(arq, chave, apagar_original=apagar_originais)
                stats["ok"] += 1
                print(f"  OK {arq.name}")
            except Exception as e:
                print(f"  ERRO {arq.name}: {e}")
                stats["erros"] += 1

    return stats


def descriptografar_pasta(pasta: Path, chave: bytes,
                           dir_saida: Optional[Path] = None,
                           recursivo: bool = True) -> dict:
    arquivos = list(pasta.rglob(f"*{EXTENSAO}") if recursivo else pasta.glob(f"*{EXTENSAO}"))
    stats    = {"ok": 0, "erros": 0}

    if not arquivos:
        log("Nenhum arquivo .vault encontrado.", "aviso")
        return stats

    if RICH:
        with Progress(TextColumn("[progress.description]{task.description}"),
                      BarColumn(), TextColumn("{task.completed}/{task.total}"),
                      TimeRemainingColumn(), console=console) as prog:
            task = prog.add_task("Descriptografando...", total=len(arquivos))
            for arq in arquivos:
                try:
                    descriptografar_arquivo(arq, chave, dir_destino=dir_saida or arq.parent)
                    stats["ok"] += 1
                except Exception as e:
                    log(f"Erro em {arq.name}: {e}", "erro")
                    stats["erros"] += 1
                prog.advance(task)
    else:
        for arq in arquivos:
            try:
                saida = descriptografar_arquivo(arq, chave, dir_destino=dir_saida or arq.parent)
                stats["ok"] += 1
                print(f"  OK {arq.name} -> {saida.name}")
            except Exception as e:
                print(f"  ERRO {arq.name}: {e}")
                stats["erros"] += 1

    return stats


def verificar_pasta(pasta: Path, chave: bytes, recursivo: bool = True) -> dict:
    arquivos = list(pasta.rglob(f"*{EXTENSAO}") if recursivo else pasta.glob(f"*{EXTENSAO}"))
    stats    = {"ok": 0, "corrompidos": 0, "total": len(arquivos)}

    for arq in arquivos:
        try:
            descriptografar_arquivo(arq, chave)
            stats["ok"] += 1
            log(f"OK: {arq.name}", "ok")
        except SystemExit:
            stats["corrompidos"] += 1
            log(f"CORROMPIDO: {arq.name}", "erro")

    return stats


# ─── Menu interativo ──────────────────────────────────────────────────────────

def _cabecalho():
    console.clear()
    console.print(Panel(
        "[bold white]CRIPTO VAULT[/bold white]\n"
        "[dim]AES-256-GCM | Criptografia de arquivos e pastas[/dim]",
        border_style="cyan", expand=False
    ))
    console.print()


def _pedir_caminho(label: str) -> Optional[Path]:
    valor = Prompt.ask(f"[cyan]{label}[/cyan]").strip().strip('"')
    if not valor:
        return None
    p = Path(valor)
    if not p.exists():
        log(f"Caminho nao encontrado: {p}", "erro")
        return None
    return p


def _pedir_chave(padrao: str = "chave.key") -> Optional[bytes]:
    valor = Prompt.ask("[cyan]Arquivo de chave[/cyan]", default=padrao).strip().strip('"')
    try:
        return carregar_chave(valor)
    except SystemExit:
        return None


def _pasta_exe() -> Path:
    """Retorna a pasta onde o exe (ou script) está."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).parent
    return Path(__file__).parent


def _carregar_chave_auto() -> Optional[bytes]:
    """Procura chave.key na mesma pasta do exe. Retorna None se não encontrar."""
    candidato = _pasta_exe() / "chave.key"
    if candidato.exists():
        try:
            return carregar_chave(str(candidato))
        except SystemExit:
            return None
    return None


def _exibir_status_chave(chave: Optional[bytes]):
    if chave:
        console.print("[green]Chave carregada: chave.key[/green]\n")
    else:
        console.print("[red]AVISO: chave.key nao encontrada na pasta do programa.[/red]")
        console.print("[dim]Coloque o arquivo chave.key na mesma pasta do cripto_vault.exe[/dim]\n")


def _cabecalho(chave: Optional[bytes] = None):
    console.clear()
    console.print(Panel(
        "[bold white]CRIPTO VAULT[/bold white]\n"
        "[dim]AES-256-GCM | Criptografia de arquivos e pastas[/dim]",
        border_style="cyan", expand=False
    ))
    console.print()
    _exibir_status_chave(chave)


def _pedir_caminho(label: str) -> Optional[Path]:
    valor = Prompt.ask(f"[cyan]{label}[/cyan]").strip().strip('"')
    if not valor:
        return None
    p = Path(valor)
    if not p.exists():
        log(f"Caminho nao encontrado: {p}", "erro")
        return None
    return p


def menu_gerar_chave(chave_global):
    console.clear()
    console.print(Panel("[bold]Gerar nova chave[/bold]", border_style="cyan", expand=False))
    console.print()
    destino = str(_pasta_exe() / "chave.key")
    gerar_chave(destino)
    pausar()
    return _carregar_chave_auto()


def menu_criptografar(chave: Optional[bytes]):
    console.clear()
    console.print(Panel("[bold]Criptografar[/bold]", border_style="cyan", expand=False))
    console.print()
    _exibir_status_chave(chave)

    if chave is None:
        log("Impossivel criptografar sem chave.key na pasta do programa.", "erro")
        pausar()
        return

    alvo = _pedir_caminho("Caminho da pasta ou arquivo a criptografar")
    if not alvo:
        pausar()
        return

    apagar = Confirm.ask("\n[yellow]Apagar arquivos originais apos criptografar?[/yellow]", default=False)

    if apagar:
        console.print()
        console.print(Panel(
            "[bold red]ATENCAO[/bold red]\n"
            "Os arquivos originais serao APAGADOS permanentemente apos criptografar.\n"
            "Certifique-se de que o arquivo chave.key esta salvo em outro lugar tambem.",
            border_style="red"
        ))
        if not Confirm.ask("[red]Confirmar apagar originais?[/red]", default=False):
            log("Operacao cancelada.", "aviso")
            pausar()
            return

    console.print()
    if alvo.is_file():
        destino = criptografar_arquivo(alvo, chave, apagar_original=apagar)
        log(f"Arquivo criptografado: [bold]{destino.name}[/bold]", "ok")
    else:
        stats = criptografar_pasta(alvo, chave, apagar_originais=apagar)
        log(f"Concluido — {stats['ok']} arquivo(s), {stats['erros']} erro(s)", "ok")

    pausar()


def menu_descriptografar(chave: Optional[bytes]):
    console.clear()
    console.print(Panel("[bold]Descriptografar[/bold]", border_style="cyan", expand=False))
    console.print()
    _exibir_status_chave(chave)

    if chave is None:
        log("Impossivel descriptografar sem chave.key na pasta do programa.", "erro")
        pausar()
        return

    alvo = _pedir_caminho("Caminho da pasta ou arquivo .vault a descriptografar")
    if not alvo:
        pausar()
        return

    console.print("[dim]Deixe em branco para restaurar na mesma pasta do arquivo[/dim]")
    saida_str = Prompt.ask("[cyan]Pasta de destino (opcional)[/cyan]", default="").strip().strip('"')
    saida     = Path(saida_str) if saida_str else None

    if saida and not saida.exists():
        saida.mkdir(parents=True, exist_ok=True)

    console.print()
    if alvo.is_file():
        resultado = descriptografar_arquivo(alvo, chave, dir_destino=saida or alvo.parent)
        log(f"Restaurado: [bold]{resultado}[/bold]", "ok")
    else:
        stats = descriptografar_pasta(alvo, chave, dir_saida=saida)
        log(f"Concluido — {stats['ok']} arquivo(s), {stats['erros']} erro(s)", "ok")

    pausar()


def menu_verificar(chave: Optional[bytes]):
    console.clear()
    console.print(Panel("[bold]Verificar integridade[/bold]", border_style="cyan", expand=False))
    console.print()
    _exibir_status_chave(chave)

    if chave is None:
        log("Impossivel verificar sem chave.key na pasta do programa.", "erro")
        pausar()
        return

    alvo = _pedir_caminho("Caminho da pasta com arquivos .vault")
    if not alvo:
        pausar()
        return

    console.print()
    stats = verificar_pasta(alvo, chave)
    console.print()
    log(f"Total: {stats['total']} | OK: {stats['ok']} | Corrompidos: {stats['corrompidos']}", "info")
    pausar()


def menu_principal():
    chave = _carregar_chave_auto()

    opcoes = {
        "1": "Criptografar arquivo ou pasta",
        "2": "Descriptografar arquivo ou pasta",
        "3": "Verificar integridade dos .vault",
        "4": "Gerar nova chave",
        "0": "Sair",
    }

    while True:
        _cabecalho(chave)
        for k, label in opcoes.items():
            cor = "red" if k == "0" else "white"
            console.print(f"  [cyan]{k}[/cyan]  [{cor}]{label}[/{cor}]")

        console.print()
        escolha = Prompt.ask("[bold cyan]Escolha uma opcao[/bold cyan]",
                             choices=list(opcoes.keys()), show_choices=False).strip()

        if escolha == "0":
            console.print("\n[dim]Ate mais.[/dim]\n")
            break
        elif escolha == "1":
            menu_criptografar(chave)
        elif escolha == "2":
            menu_descriptografar(chave)
        elif escolha == "3":
            menu_verificar(chave)
        elif escolha == "4":
            chave = menu_gerar_chave(chave)


# ─── CLI + entrypoint ─────────────────────────────────────────────────────────

def main_cli():
    parser = argparse.ArgumentParser(prog="cripto_vault",
                                     description="CriptoVault - AES-256-GCM")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_gk = sub.add_parser("gerar-chave")
    p_gk.add_argument("--saida", default="chave.key")

    p_enc = sub.add_parser("criptografar")
    p_enc.add_argument("caminho")
    p_enc.add_argument("--chave",        default="chave.key")
    p_enc.add_argument("--apagar",       action="store_true")
    p_enc.add_argument("--sem-recursao", action="store_true")

    p_dec = sub.add_parser("descriptografar")
    p_dec.add_argument("caminho")
    p_dec.add_argument("--chave",        default="chave.key")
    p_dec.add_argument("--saida",        default=None)
    p_dec.add_argument("--sem-recursao", action="store_true")

    p_ver = sub.add_parser("verificar")
    p_ver.add_argument("caminho")
    p_ver.add_argument("--chave", default="chave.key")

    p_inf = sub.add_parser("info")
    p_inf.add_argument("arquivo")

    args = parser.parse_args()

    if args.cmd == "gerar-chave":
        gerar_chave(args.saida)

    elif args.cmd == "criptografar":
        chave     = carregar_chave(args.chave)
        alvo      = Path(args.caminho)
        recursivo = not args.sem_recursao
        if alvo.is_file():
            d = criptografar_arquivo(alvo, chave, apagar_original=args.apagar)
            log(f"Criptografado: {d}", "ok")
        elif alvo.is_dir():
            s = criptografar_pasta(alvo, chave, apagar_originais=args.apagar, recursivo=recursivo)
            log(f"Concluido — {s['ok']} arquivo(s), {s['erros']} erro(s)", "ok")
        else:
            fatal(f"Caminho nao encontrado: {alvo}")

    elif args.cmd == "descriptografar":
        chave     = carregar_chave(args.chave)
        alvo      = Path(args.caminho)
        saida     = Path(args.saida) if args.saida else None
        recursivo = not args.sem_recursao
        if alvo.is_file():
            r = descriptografar_arquivo(alvo, chave, dir_destino=saida or alvo.parent)
            log(f"Restaurado: {r}", "ok")
        elif alvo.is_dir():
            s = descriptografar_pasta(alvo, chave, dir_saida=saida, recursivo=recursivo)
            log(f"Concluido — {s['ok']} arquivo(s), {s['erros']} erro(s)", "ok")
        else:
            fatal(f"Caminho nao encontrado: {alvo}")

    elif args.cmd == "verificar":
        chave = carregar_chave(args.chave)
        s     = verificar_pasta(Path(args.caminho), chave)
        log(f"Total: {s['total']} | OK: {s['ok']} | Corrompidos: {s['corrompidos']}", "info")

    elif args.cmd == "info":
        caminho = Path(args.arquivo)
        if not caminho.exists():
            fatal(f"Arquivo nao encontrado: {caminho}")
        size = caminho.stat().st_size
        with open(caminho, "rb") as f:
            magic  = f.read(8)
            versao = f.read(1)
        print(f"Valido : {'Sim' if magic == MAGIC_BYTES else 'Nao'}")
        print(f"Versao : {versao[0] if versao else '?'}")
        print(f"Tamanho: {size:,} bytes")


if __name__ == "__main__":
    if len(sys.argv) == 1 and RICH:
        try:
            menu_principal()
        except KeyboardInterrupt:
            console.print("\n[dim]Interrompido.[/dim]")
        except Exception as e:
            console.print(f"\n[red]Erro inesperado: {e}[/red]")
        finally:
            # Mantém a janela aberta ao dar duplo clique
            input("\nPressione Enter para fechar...")
    else:
        main_cli()

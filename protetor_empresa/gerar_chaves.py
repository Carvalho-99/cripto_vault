"""
Gera o par de chaves RSA-4096 da empresa.
Execute UMA vez e distribua:
  - publica.pem  → junto com protetor.exe (pode ser distribuído)
  - privada.pem  → apenas para responsáveis autorizados (NUNCA distribuir)
"""

import sys
from pathlib import Path

if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except AttributeError:
        pass
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

def main():
    print("\n=== Gerador de Chaves RSA-4096 ===\n")

    pasta = Path(__file__).parent

    pub_path  = pasta / "publica.pem"
    priv_path = pasta / "privada.pem"

    if pub_path.exists() or priv_path.exists():
        resp = input("Chaves já existem. Sobrescrever? Isso invalida arquivos já criptografados. (s/N): ")
        if resp.lower() != "s":
            print("Cancelado.")
            return

    print("Gerando par de chaves RSA-4096 (pode levar alguns segundos)...")

    chave_privada = rsa.generate_private_key(
        public_exponent=65537,
        key_size=4096,
    )

    # Salva privada
    with open(priv_path, "wb") as f:
        f.write(chave_privada.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        ))

    # Salva pública
    with open(pub_path, "wb") as f:
        f.write(chave_privada.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ))

    print(f"\n  [OK] publica.pem  - distribua junto com protetor.exe")
    print(f"  [OK] privada.pem  - guarde com seguranca, apenas responsaveis autorizados")
    print("\n  ATENÇÃO: Sem privada.pem é impossível recuperar os dados.\n")
    input("Pressione Enter para fechar...")

if __name__ == "__main__":
    main()

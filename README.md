# CriptoVault

Ferramentas de criptografia **AES-256-GCM** para proteção de arquivos e pastas no Windows.

Dois programas incluídos:

| Ferramenta | Uso |
|---|---|
| **CriptoVault** | Criptografia pessoal com chave própria |
| **Protetor Corporativo** | Criptografia empresarial com chave mestra RSA-4096 |

---

## CriptoVault — Uso pessoal

Criptografa arquivos e pastas com uma chave simétrica AES-256-GCM que você mesmo guarda.

### Como compilar

```bash
pip install cryptography rich pyinstaller
cd cripto_vault
build.bat
```

Gera `dist/cripto_vault.exe`.

### Como usar

**1. Gerar sua chave (apenas uma vez)**
```
cripto_vault.exe gerar-chave
```
Salva `chave.key` na mesma pasta. Guarde em local seguro — sem ela os dados são irrecuperáveis.

**2. Abrir o menu interativo (duplo clique)**

Basta dar duplo clique no `cripto_vault.exe`. O menu aparece automaticamente:

```
┌─────────────────────────────────────────────────┐
│ CRIPTO VAULT                                    │
│ AES-256-GCM | Criptografia de arquivos e pastas │
└─────────────────────────────────────────────────┘

  1  Criptografar arquivo ou pasta
  2  Descriptografar arquivo ou pasta
  3  Verificar integridade dos .vault
  4  Gerar nova chave
  0  Sair
```

**3. Via linha de comando**
```bash
# Criptografar pasta (mantém originais)
cripto_vault.exe criptografar C:\minha_pasta --chave chave.key

# Criptografar e apagar originais
cripto_vault.exe criptografar C:\minha_pasta --chave chave.key --apagar

# Descriptografar
cripto_vault.exe descriptografar C:\minha_pasta --chave chave.key --saida C:\restaurado

# Verificar integridade sem extrair
cripto_vault.exe verificar C:\minha_pasta --chave chave.key

# Ver informações de um arquivo .vault
cripto_vault.exe info arquivo.vault
```

### Formato do arquivo .vault

```
[ MAGIC_BYTES   8 bytes  ]  identificação do formato
[ versao        1 byte   ]
[ nonce         12 bytes ]  gerado aleatoriamente por arquivo
[ salt          32 bytes ]
[ dados_enc     ? bytes  ]  AES-256-GCM (nome original + timestamp + conteúdo)
```

---

## Protetor Corporativo — Uso empresarial

Criptografia híbrida **AES-256-GCM + RSA-4096**:

- A pasta é criptografada com uma chave AES efêmera (gerada na hora, descartada após uso)
- A chave AES é bloqueada com a **chave pública RSA** da empresa
- Apenas quem tem a **chave privada** (`privada.pem`) consegue restaurar os arquivos

### Fluxo de funcionamento

```
Funcionário                        Responsável autorizado
     │                                      │
protetor.exe + publica.pem          decryptor.exe + privada.pem
     │                                      │
Gera AES-256 efêmero                        │
Criptografa arquivos → .vault               │
Bloqueia AES com publica.pem                │
Gera CHAVE_CIFRADA.bin                      │
     │                                      │
     └──── envia pasta criptografada ───────▶
                                   Desbloqueia AES com privada.pem
                                   Restaura todos os arquivos
                                   Remove os .vault automaticamente
```

### Como compilar

```bash
pip install cryptography rich pyinstaller
cd protetor_empresa
build.bat
```

Gera `dist/protetor.exe` e `dist/decryptor.exe`.

### Configuração inicial (apenas uma vez)

```bash
python gerar_chaves.py
```

Gera dois arquivos:

| Arquivo | Para quem |
|---|---|
| `publica.pem` | Fica junto com `protetor.exe` — pode ser distribuído |
| `privada.pem` | Apenas para responsáveis autorizados — **nunca distribuir abertamente** |

### Distribuição

**Para quem vai proteger arquivos:**
```
📁 Protetor/
   protetor.exe
   publica.pem
```

**Para responsáveis autorizados:**
```
📁 Decryptor/
   decryptor.exe
   privada.pem
```

### Como usar — Protetor (criptografar)

1. Duplo clique em `protetor.exe`
2. Cole o caminho da pasta a proteger
3. Confirme — os originais são substituídos por `.vault`
4. O arquivo `CHAVE_CIFRADA.bin` é gerado dentro da pasta
5. Envie a pasta inteira para o responsável

### Como usar — Decryptor (restaurar)

1. Duplo clique em `decryptor.exe`
2. Cole o caminho da pasta protegida
3. Os arquivos originais são restaurados e os `.vault` removidos automaticamente

### Arquivos ignorados automaticamente pelo protetor

O protetor não criptografa arquivos de sistema Windows:
- `desktop.ini`
- `thumbs.db`
- Arquivos temporários do Office (`~$...`)
- `publica.pem`, `privada.pem`, `CHAVE_CIFRADA.bin`

---

## Segurança

| Algoritmo | Uso |
|---|---|
| AES-256-GCM | Criptografia dos dados (autenticada) |
| RSA-4096 OAEP-SHA256 | Proteção da chave AES (Protetor Corporativo) |
| Scrypt (N=131072) | Derivação de chave (CriptoVault) |

- A tag GCM autentica cada arquivo — qualquer adulteração é detectada
- O apagamento seguro sobrescreve os dados 3 vezes antes de deletar
- A chave AES efêmera é descartada da memória após bloquear com RSA

---

## Requisitos

- Windows 10/11
- Python 3.10+ (apenas para compilar — o `.exe` não precisa de Python)
- Dependências: `cryptography`, `rich`, `pyinstaller`

```bash
pip install cryptography rich pyinstaller
```

---

## Aviso

Estas ferramentas foram desenvolvidas para proteção legítima de dados corporativos e pessoais. O uso para fins maliciosos é ilegal e de responsabilidade exclusiva do usuário.

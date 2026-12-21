# 📁 Dados de Teste

Arquivos de amostra para exercitar o [`detector_entropia.py`](../scripts/detector_entropia.py)
em um ambiente controlado.

| Arquivo | Entropia esperada | Observação |
| :--- | :--- | :--- |
| `dados_teste.txt` | Baixa (~4–5) | Texto comum — **não** deve ser sinalizado |
| `relatorio.csv` | Baixa (~4–5) | Dados tabulares — **não** deve ser sinalizado |
| `amostra_alta_entropia.enc` | Alta (~8,0) | Bytes aleatórios simulando um arquivo cifrado — **deve** ser sinalizado |

> O arquivo `amostra_alta_entropia.enc` é apenas **ruído aleatório** gerado para
> teste (não é malware nem dado real). Ele está no `.gitignore` para não ser
> versionado; gere-o localmente quando precisar:
>
> **Windows (PowerShell):**
> ```powershell
> $bytes = New-Object byte[] 65536
> (New-Object Random).NextBytes($bytes)
> [IO.File]::WriteAllBytes("dados_teste/amostra_alta_entropia.enc", $bytes)
> ```
>
> **Linux/macOS:**
> ```bash
> head -c 65536 /dev/urandom > dados_teste/amostra_alta_entropia.enc
> ```

Depois rode:
```bash
python scripts/detector_entropia.py ./dados_teste
```

# 🧭 Regras de Detecção

Esta pasta reúne regras prontas para alimentar suas ferramentas de detecção.
Todas são **defensivas** — servem para *identificar* atividade maliciosa, não para executá-la.

| Arquivo | Tecnologia | O que detecta |
| :--- | :--- | :--- |
| [`regras-sigma.yml`](regras-sigma.yml) | **Sigma** (SIEM) | Exclusão de shadow copies, parada de defesas, SMTP por processo incomum |
| [`regras.yar`](regras.yar) | **YARA** | Strings de notas de resgate e padrões de keylogger/exfiltração |
| [`sysmon-trecho.xml`](sysmon-trecho.xml) | **Sysmon** | Telemetria de processo, rede e persistência no Windows |
| [`canary/`](canary/) | Arquivo-isca | Exemplo de *canary file* para alerta precoce de ransomware |

---

## Como usar

### Sigma
Converta para a linguagem do seu SIEM com o [`sigma-cli`](https://github.com/SigmaHQ/sigma-cli):

```bash
sigma convert -t splunk deteccao/regras-sigma.yml      # Splunk SPL
sigma convert -t microsoft365defender deteccao/regras-sigma.yml  # KQL
```

### YARA
Instale o YARA e verifique um arquivo ou diretório:

```bash
yara -r deteccao/regras.yar ./dados_teste
```

### Sysmon (Windows)
Instale/atualize a configuração (o trecho deve ser integrado à sua config completa):

```powershell
sysmon64.exe -accepteula -i sua-config-sysmon.xml
```

---

## 🪤 Canary files (arquivos-isca)

Um *canary file* é um arquivo-sentinela colocado em pastas monitoradas. Como ele
nunca deveria ser alterado por um usuário legítimo, **qualquer modificação** (típica
de ransomware cifrando em massa) dispara um alerta precoce. Veja um exemplo em
[`canary/`](canary/) e monitore-o com o detector de entropia ou com uma regra de
auditoria de arquivos (Windows Audit / auditd).

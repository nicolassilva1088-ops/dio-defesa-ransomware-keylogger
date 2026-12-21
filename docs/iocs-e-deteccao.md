# 🔎 Catálogo de IoCs e Técnicas de Detecção

Este documento reúne **Indicadores de Comprometimento (IoCs)** e abordagens de detecção para ransomware e keyloggers, mapeados sempre que possível a táticas do [MITRE ATT&CK](https://attack.mitre.org/).

---

## 1. Ransomware

### 1.1 Indicadores comportamentais (host)
| IoC | Descrição | Técnica ATT&CK |
| :--- | :--- | :--- |
| Pico de I/O de disco | Leitura + sobrescrita massiva em segundos/minutos | T1486 (Data Encrypted for Impact) |
| Aumento de entropia | Arquivos cifrados têm entropia ~8 bits/byte | T1486 |
| Renomeação em massa | Extensões alteradas (`.locked`, `.crypted`, aleatórias) | T1486 |
| Notas de resgate | Criação de `README.txt`/`.html` em vários diretórios | T1486 |
| Exclusão de backups | `vssadmin delete shadows`, `wbadmin delete` | T1490 (Inhibit System Recovery) |
| Desativação de defesas | Parar serviços de AV/EDR, alterar políticas | T1562 (Impair Defenses) |

### 1.2 Indicadores de rede
- Conexões a infraestrutura C2 antes da criptografia.
- Transferências de saída volumosas (exfiltração / dupla extorsão).
- Tráfego para serviços de armazenamento anônimo ou Tor.

### 1.3 Detecção prática
- **Canary files (iscas):** arquivos-sentinela monitorados; qualquer modificação dispara alerta.
- **Monitoramento de entropia:** varredura periódica — ver [`../scripts/detector_entropia.py`](../scripts/detector_entropia.py).
- **Regras de EDR/SIEM:** alto volume de `FileWrite` por um único processo em curto intervalo.
- **Auditoria de comandos:** alertar em `vssadmin`, `bcdedit`, `wbadmin`, `cipher /w`.

---

## 2. Keylogger

### 2.1 Indicadores comportamentais (host)
| IoC | Descrição | Técnica ATT&CK |
| :--- | :--- | :--- |
| Hook global de teclado | `SetWindowsHookEx(WH_KEYBOARD_LL)` | T1056.001 (Input Capture: Keylogging) |
| Acesso a dispositivos de entrada | Leitura de `/dev/input/*` ou X11 no Linux | T1056.001 |
| Arquivo de log oculto | Escrita contínua em `%TEMP%`, `AppData`, `/tmp` | T1074 (Data Staged) |
| Persistência | *Run keys*, *Startup*, tarefas agendadas, serviços | T1547 / T1053 |

### 2.2 Indicadores de rede (exfiltração)
| IoC | Descrição | Técnica ATT&CK |
| :--- | :--- | :--- |
| SMTP de processo incomum | Conexões em `25`, `465`, `587` por binário não-mail | T1048 (Exfiltration Over Alternative Protocol) |
| Beaconing | POSTs HTTP/HTTPS periódicos e regulares | T1041 / T1071 |
| DNS tunneling | Consultas DNS longas/anômalas | T1048.003 |

### 2.3 Detecção prática
- **Inventário de processos com conexões de saída:** ver [`../scripts/verificar_processos.py`](../scripts/verificar_processos.py).
- **Egress filtering:** só servidores de e-mail autorizados falam SMTP para fora.
- **Baseline de persistência:** comparar *Run keys*/tarefas agendadas contra uma linha de base conhecida.
- **Antivírus comportamental:** alertar processos que instalam hooks globais de teclado.

---

## 3. Fontes de telemetria recomendadas

| Camada | Fonte |
| :--- | :--- |
| Endpoint | Sysmon (Windows), auditd (Linux), EDR |
| Rede | NetFlow, logs de firewall/proxy, IDS (Suricata/Zeek) |
| Identidade | Logs de autenticação, alertas de MFA |
| Aplicação | Logs de e-mail (SMTP), DNS |

> **Dica:** centralize tudo em um SIEM e crie regras de correlação (ex.: "processo novo" + "hook de teclado" + "conexão SMTP" = alerta de alta severidade).

# 🛡️ Defesa contra Ransomware e Keyloggers — Projeto Prático de Cibersegurança

![Tipo](https://img.shields.io/badge/tipo-educacional-blue)
![Foco](https://img.shields.io/badge/foco-defensivo-brightgreen)
![Python](https://img.shields.io/badge/python-3.9%2B-yellow)
![Licença](https://img.shields.io/badge/licen%C3%A7a-MIT-lightgrey)
![DIO](https://img.shields.io/badge/bootcamp-DIO-9cf)

> ⚠️ **Aviso Legal e Ético:** Este repositório tem finalidade **estritamente educacional e defensiva**, desenvolvido como parte do desafio prático de Cibersegurança da **DIO (Digital Innovation One)**. Todo o conteúdo foca em **prevenção, detecção e resposta** a ameaças. **Não há código ofensivo, malware funcional ou ferramentas de captura/exfiltração** neste repositório — apenas material de estudo, diagramas e ferramentas de **detecção/defesa**. O desafio permite explicitamente **implementar ou documentar** os exemplos; aqui a opção é pela **documentação detalhada + ferramentas defensivas**.

---

## 📑 Sumário

- [Sobre o Projeto](#-sobre-o-projeto)
- [Objetivos de Aprendizagem](#-objetivos-de-aprendizagem)
- [Estrutura do Repositório](#-estrutura-do-repositório)
- [Ambiente de Laboratório Seguro](#-ambiente-de-laboratório-seguro)
- [1. Ransomware — Análise Conceitual](#-1-ransomware--análise-conceitual)
- [2. Keylogger — Análise Conceitual](#️-2-keylogger--análise-conceitual)
- [Vetores de Infecção e Brechas Humanas](#-vetores-de-infecção-e-brechas-humanas)
- [Estratégias de Defesa](#️-estratégias-de-defesa)
- [Ferramentas Defensivas Incluídas](#-ferramentas-defensivas-incluídas)
- [Glossário](#-glossário)
- [Referências](#-referências-e-documentações-oficiais)

---

## 📌 Sobre o Projeto

Compreender como as ameaças operam nos bastidores é essencial para construir defesas sólidas. Este projeto documenta a arquitetura conceitual, os vetores de exploração e, principalmente, as **contramedidas defensivas** para duas das ameaças mais recorrentes no cenário atual:

1. **Ransomware:** malware que indisponibiliza dados por meio de criptografia, exigindo resgate para restaurar o acesso.
2. **Keylogger:** spyware que captura silenciosamente eventos de digitação para roubar credenciais e informações sensíveis.

A proposta aqui **não é reproduzir as ameaças**, e sim ensinar a **reconhecê-las, detectá-las e neutralizá-las**.

---

## 🎯 Objetivos de Aprendizagem

- Compreender, em nível conceitual, o fluxo operacional de **ransomwares** e **keyloggers**;
- Identificar como falhas técnicas e brechas humanas (engenharia social) viabilizam a infecção inicial;
- Mapear **Indicadores de Comprometimento (IoCs)** úteis para detecção;
- Estruturar estratégias práticas de **detecção, mitigação, resposta a incidentes e prevenção**;
- Praticar com **ferramentas defensivas** (análise de entropia e verificação de processos suspeitos).

---

## 📂 Estrutura do Repositório

```text
📦 dio-defesa-ransomware-keylogger
 ┣ 📄 README.md                         # Este documento (visão geral do projeto)
 ┣ 📄 LICENSE                           # Licença MIT + aviso educacional
 ┣ 📄 .gitignore                        # Arquivos ignorados pelo Git
 ┣ 📂 docs/
 ┃ ┣ 📄 iocs-e-deteccao.md              # Catálogo de IoCs e técnicas de detecção
 ┃ ┣ 📄 resposta-a-incidentes.md        # Playbook de resposta a incidentes (IR)
 ┃ ┣ 📄 checklist-hardening.md          # Checklist prático de hardening/prevenção
 ┃ ┗ 📄 glossario.md                    # Glossário de termos de cibersegurança
 ┣ 📂 diagramas/
 ┃ ┣ 📄 fluxo-ransomware.md             # Diagrama conceitual (Mermaid)
 ┃ ┗ 📄 fluxo-keylogger.md              # Diagrama conceitual (Mermaid)
 ┣ 📂 deteccao/
 ┃ ┣ 📄 regras-sigma.yml                # Regras Sigma (SIEM)
 ┃ ┣ 📄 regras.yar                      # Regras YARA
 ┃ ┣ 📄 sysmon-trecho.xml               # Trecho de config do Sysmon (Windows)
 ┃ ┗ 📂 canary/                         # Exemplo de canary file (arquivo-isca)
 ┣ 📂 scripts/
 ┃ ┣ 📄 detector_entropia.py            # Detecção de arquivos criptografados (IoC de ransomware)
 ┃ ┣ 📄 verificar_processos.py          # Verificação de processos/conexões suspeitas (IoC de keylogger)
 ┃ ┗ 📄 requirements.txt                # Dependências dos scripts defensivos
 ┣ 📂 dados_teste/                      # Amostras para exercitar o detector de entropia
 ┗ 📂 images/                           # (Opcional) Capturas e evidências do laboratório isolado
```

---

## 🧪 Ambiente de Laboratório Seguro

Qualquer estudo de comportamento de malware exige **isolamento rigoroso** para evitar impactos no sistema hospedeiro ou na rede:

- **Virtualização isolada:** Máquina Virtual (VirtualBox / VMware) dedicada exclusivamente a testes.
- **Snapshots:** ponto de restauração limpo antes de qualquer execução, permitindo reverter o sistema em segundos.
- **Isolamento de rede:** interface em modo *Host-Only* ou desconectada, impedindo comunicações externas.
- **Escopo restrito:** testes limitados a arquivos fictícios (ex.: `dados_teste.txt`) em um diretório controlado.

---

## 🔐 1. Ransomware — Análise Conceitual

Ransomwares tornam os dados inacessíveis cifrando o conteúdo das vítimas e exigindo pagamento (normalmente em criptomoeda) pela chave de descriptografia. Famílias modernas adotam **dupla extorsão**: exfiltram os dados antes de cifrar e ameaçam vazá-los.

### Fluxo típico (alto nível)

```mermaid
flowchart LR
    A["Infecção inicial<br/>(phishing, RDP exposto)"] --> B["Execução e persistência"]
    B --> C["Reconhecimento<br/>e movimentação lateral"]
    C --> D["Exfiltração de dados<br/>(dupla extorsão)"]
    D --> E["Criptografia em massa<br/>dos arquivos"]
    E --> F["Nota de resgate"]
```

> Diagrama detalhado em [`diagramas/fluxo-ransomware.md`](diagramas/fluxo-ransomware.md).

### Principais Indicadores de Comprometimento (IoCs)
- **Pico anormal de I/O de disco:** leitura e sobrescrita massiva de arquivos em curto intervalo.
- **Alteração de entropia:** arquivos passam a apresentar **alta entropia** (característica de dados cifrados) → detectável com [`scripts/detector_entropia.py`](scripts/detector_entropia.py).
- **Mudança de extensões** ou criação repetitiva de notas de resgate (`.txt`/`.html`) em vários diretórios.
- **Exclusão de *shadow copies*** (`vssadmin delete shadows`) e desativação de backups.

---

## ⌨️ 2. Keylogger — Análise Conceitual

Keyloggers registram as teclas digitadas (e às vezes capturas de tela ou conteúdo da área de transferência) para roubar credenciais, enviando os dados coletados a um servidor ou e-mail do atacante.

### Fluxo típico (alto nível)

```mermaid
flowchart LR
    A["Infecção inicial<br/>(anexo, download trojanizado)"] --> B["Registro de hook<br/>de teclado"]
    B --> C["Captura de teclas<br/>e credenciais"]
    C --> D["Armazenamento local<br/>(log oculto)"]
    D --> E["Exfiltração periódica<br/>(SMTP / HTTP beaconing)"]
```

> Diagrama detalhado em [`diagramas/fluxo-keylogger.md`](diagramas/fluxo-keylogger.md).

### Principais Indicadores de Comprometimento (IoCs)
- **Processos desconhecidos mantendo *hooks* globais de teclado** (`SetWindowsHookEx` no Windows; acesso a `/dev/input` ou X11 no Linux).
- **Conexões de saída suspeitas:** processos não assinados em portas SMTP (`25`, `465`, `587`) ou *beaconing* HTTP/HTTPS periódico → detectável com [`scripts/verificar_processos.py`](scripts/verificar_processos.py).
- **Escrita contínua em arquivos ocultos / temporários** sincronizada com a digitação.
- **Entradas de persistência** em *Startup*, *Registry Run keys* ou tarefas agendadas.

---

## 🎯 Vetores de Infecção e Brechas Humanas

| Vetor de Ataque | Como Ocorre |
| :--- | :--- |
| **Phishing e Spear Phishing** | E-mails/mensagens fraudulentas induzindo a abrir anexos (`.exe`, `.scr`, `.iso`, macros) ou clicar em links falsos. |
| **Downloads piratas / fontes não confiáveis** | Executáveis trojanizados distribuídos como ativadores, jogos ou software "gratuito". |
| **Credenciais expostas (RDP / VPN)** | Senhas fracas ou reutilizadas sem MFA, permitindo acesso remoto direto. |
| **Softwares desatualizados** | SO, navegadores e aplicações sem patches de segurança. |

---

## 🛡️ Estratégias de Defesa

A proteção eficaz exige **Defesa em Profundidade** (*Defense in Depth*). Veja o detalhamento em:

- 📄 [`docs/iocs-e-deteccao.md`](docs/iocs-e-deteccao.md) — IoCs e técnicas de detecção
- 📄 [`docs/resposta-a-incidentes.md`](docs/resposta-a-incidentes.md) — Playbook de resposta a incidentes
- 📄 [`docs/checklist-hardening.md`](docs/checklist-hardening.md) — Checklist de prevenção e hardening

### Resumo rápido

**Contra Ransomware**
- Backup **3-2-1** com cópia **offline/imutável**.
- **EDR** e *Controlled Folder Access* (Windows Defender).
- **Segmentação de rede** e **menor privilégio** para conter movimentação lateral.

**Contra Keyloggers**
- **MFA** (TOTP, FIDO2/Passkey) neutraliza senhas capturadas.
- **Gerenciadores de senha** reduzem a digitação manual.
- **Egress filtering** bloqueia exfiltração via SMTP/HTTP.
- **Antivírus comportamental** e verificação de processos/persistência.

---

## 🧰 Ferramentas Defensivas Incluídas

| Script | Função | Ameaça alvo |
| :--- | :--- | :--- |
| [`scripts/detector_entropia.py`](scripts/detector_entropia.py) | Varre um diretório e sinaliza arquivos com **entropia anormalmente alta** (possível criptografia por ransomware). Somente leitura. | Ransomware |
| [`scripts/verificar_processos.py`](scripts/verificar_processos.py) | Lista processos com **conexões de saída suspeitas** (portas SMTP e correlatas). Somente leitura. | Keylogger / Exfiltração |

Além dos scripts, o repositório traz **regras de detecção** prontas em [`deteccao/`](deteccao/) (Sigma, YARA e Sysmon) e um exemplo de **canary file**.

> Instalação das dependências: `pip install -r scripts/requirements.txt`

### Exemplo de execução (detector de entropia)

```console
$ python scripts/detector_entropia.py ./dados_teste
======================================================================
 DETECTOR DE ENTROPIA — análise defensiva (somente leitura)
 Diretório: .../dados_teste
 Limiar de alerta: 7.8 bits/byte
======================================================================

Arquivos analisados: 3

[!] 1 arquivo(s) com entropia >= 7.8:
    ENTROPIA    TAMANHO  ARQUIVO
       7.998      64 KB  .../dados_teste/amostra_alta_entropia.enc  <== VERIFICAR

Observação: alta entropia também ocorre em arquivos legitimamente
comprimidos/criptografados. Correlacione com outros IoCs ...
```

> `dados_teste.txt` e `relatorio.csv` (texto comum) **não** são sinalizados; o arquivo
> de ruído aleatório de alta entropia **é** — exatamente o comportamento esperado de
> um IoC de ransomware. Veja como gerar a amostra em [`dados_teste/README.md`](dados_teste/README.md).

---

## 📖 Glossário

Termos técnicos usados neste projeto estão explicados em [`docs/glossario.md`](docs/glossario.md)
(C2, EDR, IoC, egress filtering, dupla extorsão, MFA, entropia, e outros).

---

## 📚 Referências e Documentações Oficiais

- [CISA – #StopRansomware Guide](https://www.cisa.gov/stopransomware)
- [MITRE ATT&CK](https://attack.mitre.org/)
- [NIST SP 800-61r2 – Computer Security Incident Handling Guide](https://csrc.nist.gov/pubs/sp/800/61/r2/final)
- [Python 3 – Documentação Oficial](https://docs.python.org/pt-br/3/)
- [Cryptography (Fernet Symmetric Encryption)](https://cryptography.io/en/latest/fernet/)

---

*Projeto documentado para fins acadêmicos e composição de portfólio técnico no bootcamp de Cibersegurança da DIO.*

# 📖 Glossário de Cibersegurança

Termos usados ao longo deste projeto, em ordem alfabética.

| Termo | Definição |
| :--- | :--- |
| **Air-gapped** | Sistema/backup fisicamente isolado de redes, inacessível remotamente. |
| **Allowlisting (whitelisting)** | Política que permite executar apenas aplicativos previamente aprovados. |
| **ATT&CK (MITRE)** | Base de conhecimento pública de táticas e técnicas usadas por atacantes. |
| **Beaconing** | Comunicação periódica e regular de um host infectado com o servidor do atacante. |
| **Backup 3-2-1** | 3 cópias dos dados, em 2 tipos de mídia, com 1 cópia offsite/offline. |
| **C2 (Command & Control)** | Infraestrutura que o atacante usa para comandar os sistemas infectados. |
| **Canary file** | Arquivo-isca monitorado; sua alteração sinaliza possível ransomware. |
| **Dupla extorsão** | Tática em que o atacante exfiltra os dados antes de cifrar e ameaça vazá-los. |
| **EDR (Endpoint Detection & Response)** | Solução que monitora endpoints, detecta e responde a ameaças. |
| **Egress filtering** | Controle do tráfego de **saída** da rede, bloqueando conexões não autorizadas. |
| **Engenharia social** | Manipulação psicológica para induzir a vítima a agir (ex.: phishing). |
| **Entropia (Shannon)** | Medida de aleatoriedade de dados; dados cifrados têm entropia alta (~8 bits/byte). |
| **Exfiltração** | Transferência não autorizada de dados para fora do ambiente da vítima. |
| **FIDO2 / Passkey** | Padrão de autenticação forte resistente a phishing. |
| **Hardening** | Processo de reduzir a superfície de ataque reforçando configurações. |
| **Hook (de teclado)** | Mecanismo que intercepta eventos do sistema (ex.: teclas) — abusado por keyloggers. |
| **IoC (Indicador de Comprometimento)** | Evidência observável de uma intrusão (hash, IP, comportamento). |
| **IR (Incident Response)** | Processo estruturado de resposta a incidentes de segurança. |
| **Keylogger** | Spyware que registra as teclas digitadas para roubar informações. |
| **Lateral movement** | Movimentação do atacante entre sistemas dentro da rede comprometida. |
| **MFA (Multi-Factor Authentication)** | Autenticação com mais de um fator (senha + token/biometria). |
| **Menor privilégio** | Princípio de conceder apenas os acessos estritamente necessários. |
| **Patch management** | Processo de manter sistemas e softwares atualizados com correções. |
| **Phishing** | Fraude que se passa por fonte confiável para roubar dados ou induzir ações. |
| **Ransomware** | Malware que cifra dados e exige resgate para liberá-los. |
| **RDP (Remote Desktop Protocol)** | Protocolo de acesso remoto do Windows; alvo comum quando exposto. |
| **Sandbox** | Ambiente isolado para executar/analisar código suspeito com segurança. |
| **Shadow copies (VSS)** | Cópias de sombra do Windows; ransomwares costumam apagá-las. |
| **SIEM** | Plataforma que centraliza e correlaciona logs para detecção de ameaças. |
| **Sigma** | Formato aberto e genérico de regras de detecção para SIEM. |
| **SMTP** | Protocolo de envio de e-mail; abusado para exfiltração (portas 25/465/587). |
| **Snapshot** | Ponto de restauração de uma VM, permitindo reverter o estado rapidamente. |
| **Spear phishing** | Phishing direcionado a um alvo específico, mais personalizado. |
| **Sysmon** | Ferramenta da Microsoft que gera telemetria detalhada de endpoints. |
| **YARA** | Linguagem/ferramenta para criar regras que identificam artefatos maliciosos. |
| **Zero-day** | Vulnerabilidade desconhecida do fornecedor, sem correção disponível. |

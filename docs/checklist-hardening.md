# ✅ Checklist de Hardening e Prevenção

Controles práticos de **Defesa em Profundidade** para reduzir a superfície de ataque de ransomware e keyloggers.

---

## 1. Backup e Recuperação (anti-ransomware)
- [ ] Estratégia **3-2-1**: 3 cópias, 2 mídias, 1 *offsite*.
- [ ] Pelo menos uma cópia **offline ou imutável** (WORM / air-gapped).
- [ ] **Testes de restauração** periódicos (backup não testado não é backup).
- [ ] Backups isolados do domínio e com credenciais próprias.

## 2. Identidade e Acesso
- [ ] **MFA** em tudo que for exposto (VPN, RDP, e-mail, nuvem, admin).
- [ ] Preferir **FIDO2/Passkeys** (resistentes a phishing) a OTP por SMS.
- [ ] **Menor privilégio:** contas de uso diário sem direitos de administrador.
- [ ] Contas administrativas separadas e com *Just-in-Time* quando possível.
- [ ] Política de senhas fortes + **gerenciador de senhas** (reduz digitação → mitiga keylogger).

## 3. Rede
- [ ] **Segmentação** (VLANs, microssegmentação) para conter movimentação lateral.
- [ ] **Egress filtering:** bloquear SMTP (`25/465/587`) de hosts que não são servidores de e-mail.
- [ ] Desativar/limitar **RDP exposto**; usar VPN + MFA e *geofencing*.
- [ ] IDS/IPS (Suricata/Zeek) e proxy com inspeção.

## 4. Endpoint
- [ ] **EDR** com detecção comportamental e resposta.
- [ ] **Controlled Folder Access** (Windows Defender) nas pastas de usuário.
- [ ] **Application allowlisting** (WDAC/AppLocker) — só binários assinados/homologados.
- [ ] Bloquear **macros** de origem da internet no Office.
- [ ] Desativar **Windows Script Host** onde não for necessário.
- [ ] **Sysmon** (Windows) / **auditd** (Linux) alimentando o SIEM.

## 5. E-mail e Navegação
- [ ] Filtro anti-phishing + *sandbox* de anexos.
- [ ] **SPF, DKIM e DMARC** configurados.
- [ ] Reescrita/análise de links e banners de "remetente externo".
- [ ] Bloqueio de anexos perigosos (`.exe`, `.scr`, `.iso`, `.js`, `.vbs`).

## 6. Gestão de Vulnerabilidades
- [ ] **Patch management** ágil (SO, navegadores, VPN, servidores expostos primeiro).
- [ ] Varreduras de vulnerabilidade recorrentes.
- [ ] Remoção de software/serviços sem uso.

## 7. Monitoramento e Detecção
- [ ] Centralização de logs em **SIEM**.
- [ ] Alertas para IoCs de [`iocs-e-deteccao.md`](iocs-e-deteccao.md).
- [ ] **Canary files** e monitoramento de entropia.
- [ ] Baseline de persistência (*Run keys*, tarefas agendadas).

## 8. Pessoas e Processos
- [ ] **Treinamento** e simulações de phishing recorrentes.
- [ ] Plano de **resposta a incidentes** testado (ver [`resposta-a-incidentes.md`](resposta-a-incidentes.md)).
- [ ] Canal fácil para **reportar** e-mails/atividades suspeitas.
- [ ] Revisões de acesso periódicas (*joiner/mover/leaver*).

---

> 🔁 Revise este checklist a cada trimestre e após cada incidente ou lição aprendida.

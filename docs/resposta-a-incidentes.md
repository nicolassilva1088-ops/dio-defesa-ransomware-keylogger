# 🚨 Playbook de Resposta a Incidentes (IR)

Baseado no ciclo de vida do [NIST SP 800-61r2](https://csrc.nist.gov/pubs/sp/800/61/r2/final). Aplicável a incidentes de **ransomware** e **keylogger/roubo de credenciais**.

---

## Fase 0 — Preparação (antes do incidente)
- [ ] Inventário de ativos e dados críticos atualizado.
- [ ] Backups **3-2-1** testados, com cópia **offline/imutável**.
- [ ] Plano de IR documentado, com papéis e contatos (CSIRT, jurídico, comunicação).
- [ ] EDR/SIEM implantados e gerando telemetria.
- [ ] Credenciais de emergência (*break-glass*) guardadas com segurança.

---

## Fase 1 — Detecção e Análise
1. **Validar o alerta** (descartar falso positivo).
2. **Classificar a severidade** (escopo, dados afetados, criticidade).
3. **Identificar o paciente zero** e o vetor inicial (e-mail, RDP, download).
4. **Determinar a ameaça:**
   - *Ransomware:* arquivos cifrados, nota de resgate, picos de entropia/I/O.
   - *Keylogger:* hook de teclado, log oculto, conexões SMTP/beaconing suspeitas.
5. **Preservar evidências:** imagens de disco/memória, logs, hashes. **Não desligar** a máquina abruptamente (perde memória volátil) — prefira **isolar**.

---

## Fase 2 — Contenção

### Contenção de curto prazo
- [ ] **Isolar** os hosts afetados da rede (cabo/Wi-Fi/porta do switch), **sem desligar**.
- [ ] Bloquear IoCs de rede (IPs/domínios C2) no firewall/proxy.
- [ ] Suspender contas comprometidas e **forçar reset de senhas + revogar sessões/tokens**.

### Contenção de longo prazo
- [ ] Segmentar a rede para impedir movimentação lateral.
- [ ] Aplicar regras de EDR para bloquear o binário malicioso (por hash).
- [ ] Reforçar *egress filtering* (fechar SMTP/HTTP de saída não autorizado).

> ⚠️ **Ransomware:** **não pague o resgate** por padrão. O pagamento não garante recuperação, financia o crime e pode ter implicações legais. Envolva jurídico e autoridades.

---

## Fase 3 — Erradicação
- [ ] Remover malware, *backdoors* e mecanismos de persistência (*Run keys*, tarefas, serviços).
- [ ] Identificar e corrigir a **vulnerabilidade/vetor** explorado (patch, fechar RDP, MFA).
- [ ] Verificar todo o ambiente por IoCs (varredura com indicadores coletados).
- [ ] Preferir **reimagem** de hosts gravemente comprometidos a "limpeza" manual.

---

## Fase 4 — Recuperação
- [ ] Restaurar dados a partir de **backups limpos e verificados**.
- [ ] Reintegrar sistemas monitorando de perto (reinfecção).
- [ ] Rotacionar todas as credenciais potencialmente capturadas.
- [ ] Validar integridade e funcionamento antes de retornar à produção.

---

## Fase 5 — Lições Aprendidas (pós-incidente)
- [ ] Reunião de *post-mortem* em até 2 semanas.
- [ ] Documentar linha do tempo, causa-raiz, impacto e custo.
- [ ] Atualizar controles, regras de detecção e este playbook.
- [ ] Treinar/reforçar conscientização conforme o vetor explorado.

---

## Contatos de Emergência (preencher)

| Papel | Nome | Contato |
| :--- | :--- | :--- |
| Líder de IR / CSIRT | | |
| Infraestrutura / Redes | | |
| Jurídico / Compliance | | |
| Comunicação / RP | | |
| Autoridade competente | | |

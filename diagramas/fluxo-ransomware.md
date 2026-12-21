# Fluxo Conceitual — Ransomware (visão defensiva)

Diagrama de alto nível do ciclo de vida de um ataque de ransomware, com os pontos onde cada **controle defensivo** atua.

![Fluxo conceitual de ransomware: cadeia de ataque e controles defensivos](../images/fluxo-ransomware.svg)

> Versão em código (Mermaid) do mesmo diagrama:

```mermaid
flowchart TB
    subgraph ATAQUE["Cadeia de Ataque"]
        direction TB
        A["1. Infecção inicial<br/>phishing / RDP exposto / download trojanizado"]
        B["2. Execução e persistência"]
        C["3. Reconhecimento e<br/>movimentação lateral"]
        D["4. Exfiltração de dados<br/>(dupla extorsão)"]
        E["5. Criptografia em massa<br/>+ exclusão de backups"]
        F["6. Nota de resgate"]
        A --> B --> C --> D --> E --> F
    end

    subgraph DEFESA["Controles Defensivos"]
        direction TB
        D1["Anti-phishing, MFA,<br/>fechar RDP"]
        D2["EDR, allowlisting,<br/>bloqueio de macros"]
        D3["Segmentação de rede,<br/>menor privilégio"]
        D4["Egress filtering,<br/>DLP"]
        D5["Controlled Folder Access,<br/>canary files, backup imutável"]
        D6["Plano de IR,<br/>restauração de backup"]
    end

    A -.mitigado por.-> D1
    B -.mitigado por.-> D2
    C -.mitigado por.-> D3
    D -.mitigado por.-> D4
    E -.mitigado por.-> D5
    F -.respondido por.-> D6
```

**Ponto-chave:** quanto mais cedo na cadeia o ataque é interrompido, menor o impacto. O backup imutável é a última linha de defesa que garante a **recuperação sem pagar resgate**.

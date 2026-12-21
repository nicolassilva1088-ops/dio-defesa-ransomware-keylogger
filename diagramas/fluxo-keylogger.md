# Fluxo Conceitual — Keylogger (visão defensiva)

Diagrama de alto nível do funcionamento de um keylogger e dos **controles defensivos** correspondentes.

![Fluxo conceitual de keylogger: cadeia de ataque e controles defensivos](../images/fluxo-keylogger.svg)

> Versão em código (Mermaid) do mesmo diagrama:

```mermaid
flowchart TB
    subgraph ATAQUE["Cadeia de Ataque"]
        direction TB
        A["1. Infecção inicial<br/>anexo / download trojanizado"]
        B["2. Registro de hook<br/>de teclado + persistência"]
        C["3. Captura de teclas<br/>e credenciais"]
        D["4. Armazenamento local<br/>(log oculto)"]
        E["5. Exfiltração periódica<br/>SMTP / HTTP beaconing"]
        A --> B --> C --> D --> E
    end

    subgraph DEFESA["Controles Defensivos"]
        direction TB
        D1["Filtro de e-mail,<br/>allowlisting, conscientização"]
        D2["Antivírus comportamental,<br/>baseline de persistência"]
        D3["MFA + gerenciador de senhas<br/>(neutraliza a captura)"]
        D4["Monitoramento de arquivos<br/>ocultos / Sysmon"]
        D5["Egress filtering<br/>(bloquear SMTP de saída)"]
    end

    A -.mitigado por.-> D1
    B -.mitigado por.-> D2
    C -.mitigado por.-> D3
    D -.mitigado por.-> D4
    E -.mitigado por.-> D5
```

**Ponto-chave:** mesmo que a senha seja capturada, o **MFA** impede o acesso, e o **egress filtering** corta a exfiltração — defesa em camadas.

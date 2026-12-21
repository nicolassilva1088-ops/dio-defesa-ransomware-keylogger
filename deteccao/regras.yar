/*
   Regras YARA — Detecção defensiva de Ransomware e Keylogger
   Projeto Educacional DIO — Defesa contra Ransomware e Keyloggers

   Uso:  yara -r regras.yar <arquivo_ou_diretorio>

   Objetivo: IDENTIFICAR artefatos suspeitos (notas de resgate, strings de
   keylogger/exfiltração). São assinaturas de DETECÇÃO, não código ofensivo.
*/

rule Nota_De_Resgate_Ransomware
{
    meta:
        descricao = "Detecta textos típicos de notas de resgate de ransomware"
        autor = "Projeto DIO - Defesa"
        referencia = "https://attack.mitre.org/techniques/T1486/"
        severidade = "alta"
    strings:
        $r1 = "your files have been encrypted" nocase ascii wide
        $r2 = "seus arquivos foram criptografados" nocase ascii wide
        $r3 = "bitcoin" nocase ascii wide
        $r4 = "decrypt" nocase ascii wide
        $r5 = "ransom" nocase ascii wide
        $r6 = "pay the ransom" nocase ascii wide
        $r7 = ".onion" nocase ascii wide
    condition:
        3 of them
}

rule Indicadores_Keylogger_Python
{
    meta:
        descricao = "Detecta padrões de keylogger/exfiltração em scripts Python"
        autor = "Projeto DIO - Defesa"
        referencia = "https://attack.mitre.org/techniques/T1056.001/"
        severidade = "alta"
    strings:
        $hook1 = "pynput" nocase ascii wide
        $hook2 = "keyboard.Listener" nocase ascii wide
        $hook3 = "on_press" nocase ascii wide
        $hook4 = "SetWindowsHookEx" nocase ascii wide
        $exfil1 = "smtplib" nocase ascii wide
        $exfil2 = "SMTP(" nocase ascii wide
        $exfil3 = "sendmail" nocase ascii wide
    condition:
        (2 of ($hook*)) and (1 of ($exfil*))
}

rule Comando_Inibir_Recuperacao
{
    meta:
        descricao = "Detecta comandos de exclusão de backups/shadow copies em artefatos"
        autor = "Projeto DIO - Defesa"
        referencia = "https://attack.mitre.org/techniques/T1490/"
        severidade = "media"
    strings:
        $c1 = "vssadmin delete shadows" nocase ascii wide
        $c2 = "wbadmin delete catalog" nocase ascii wide
        $c3 = "bcdedit" nocase ascii wide
        $c4 = "wmic shadowcopy delete" nocase ascii wide
    condition:
        any of them
}

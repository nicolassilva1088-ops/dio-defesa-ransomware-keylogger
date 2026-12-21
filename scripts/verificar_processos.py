#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
verificar_processos.py — Ferramenta DEFENSIVA de verificação de processos.

Lista processos em execução que mantêm CONEXÕES DE SAÍDA, destacando aqueles
em portas comumente usadas para exfiltração (SMTP: 25/465/587) ou por
interpretadores (python, powershell, etc.) — um possível IoC de keylogger /
spyware que tenta "ligar para casa".

Este script é SOMENTE LEITURA: não encerra, injeta nem modifica processos.
Serve para triagem e correlação durante análise defensiva.

Requer a biblioteca `psutil`:  pip install psutil
(Dica: algumas informações exigem privilégios de administrador/root.)

Uso:
    python verificar_processos.py
    python verificar_processos.py --todas-conexoes

Projeto educacional DIO — Defesa contra Ransomware e Keyloggers.
"""

import argparse
import sys

try:
    import psutil
except ImportError:
    print("[ERRO] A biblioteca 'psutil' não está instalada.")
    print("       Instale com:  pip install psutil")
    sys.exit(1)

# Portas frequentemente associadas a exfiltração via e-mail.
PORTAS_SMTP = {25, 465, 587}

# Nomes de processo que merecem atenção extra ao fazer conexões externas
# (interpretadores e binários frequentemente abusados).
PROCESSOS_DE_INTERESSE = {
    "python", "python3", "pythonw", "powershell", "pwsh", "cmd",
    "wscript", "cscript", "mshta", "rundll32", "regsvr32",
}

# Redes consideradas locais/privadas (não contam como "saída" para a internet).
def eh_endereco_externo(ip: str) -> bool:
    if not ip:
        return False
    if ip.startswith(("127.", "10.", "192.168.", "::1", "fe80:")):
        return False
    # Faixa 172.16.0.0 – 172.31.255.255
    if ip.startswith("172."):
        try:
            segundo = int(ip.split(".")[1])
            if 16 <= segundo <= 31:
                return False
        except (IndexError, ValueError):
            pass
    return True


def nome_base(nome: str) -> str:
    if not nome:
        return "?"
    return nome.lower().removesuffix(".exe")


def main():
    parser = argparse.ArgumentParser(
        description="Verificador defensivo de processos com conexões de saída "
                    "suspeitas (IoC de keylogger/exfiltração). Somente leitura."
    )
    parser.add_argument("--todas-conexoes", action="store_true",
                        help="Lista TODAS as conexões externas, não só as suspeitas.")
    args = parser.parse_args()

    print("=" * 74)
    print(" VERIFICADOR DE PROCESSOS — análise defensiva (somente leitura)")
    print("=" * 74)

    try:
        conexoes = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError):
        print("[AVISO] Acesso negado a algumas conexões. Execute como "
              "administrador/root para um resultado completo.")
        conexoes = []

    achados = []
    for conn in conexoes:
        if conn.status != psutil.CONN_ESTABLISHED or not conn.raddr:
            continue
        ip_remoto = conn.raddr.ip
        porta_remota = conn.raddr.port
        if not eh_endereco_externo(ip_remoto):
            continue

        # Resolve o processo dono da conexão.
        try:
            proc = psutil.Process(conn.pid) if conn.pid else None
            pnome = proc.name() if proc else "?"
            pexe = proc.exe() if proc else ""
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pnome, pexe = "?", ""

        base = nome_base(pnome)
        suspeito = (porta_remota in PORTAS_SMTP) or (base in PROCESSOS_DE_INTERESSE)

        if suspeito or args.todas_conexoes:
            motivos = []
            if porta_remota in PORTAS_SMTP:
                motivos.append(f"porta SMTP {porta_remota}")
            if base in PROCESSOS_DE_INTERESSE:
                motivos.append("interpretador/binário de interesse")
            achados.append({
                "pid": conn.pid,
                "nome": pnome,
                "exe": pexe,
                "remoto": f"{ip_remoto}:{porta_remota}",
                "motivos": ", ".join(motivos) if motivos else "conexão externa",
                "suspeito": suspeito,
            })

    if not achados:
        print("\n[OK] Nenhuma conexão de saída suspeita encontrada.")
    else:
        print(f"\n{len(achados)} conexão(ões) para análise:\n")
        for a in achados:
            marca = "[!]" if a["suspeito"] else "   "
            print(f"{marca} PID {a['pid']} | {a['nome']}")
            print(f"      Destino : {a['remoto']}")
            print(f"      Motivo  : {a['motivos']}")
            if a["exe"]:
                print(f"      Caminho : {a['exe']}")
            print()

    print("Observação: a presença de uma conexão não confirma, por si só, um")
    print("comprometimento. Verifique assinatura do binário, caminho, persistência")
    print("e correlacione com outros IoCs (ver docs/iocs-e-deteccao.md).")


if __name__ == "__main__":
    main()

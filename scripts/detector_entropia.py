#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
detector_entropia.py — Ferramenta DEFENSIVA de detecção de ransomware.

Varre um diretório (somente LEITURA) e calcula a entropia de Shannon de cada
arquivo. Arquivos cifrados por ransomware tendem a apresentar entropia muito
alta (próxima de 8,0 bits/byte), semelhante a dados comprimidos/aleatórios.
Este script NÃO modifica, move ou apaga nenhum arquivo — apenas analisa e
relata possíveis Indicadores de Comprometimento (IoCs).

Uso:
    python detector_entropia.py <diretorio> [--limite 7.8] [--amostra 65536]

Exemplos:
    python detector_entropia.py ./dados_teste
    python detector_entropia.py "C:/Users/fulano/Documentos" --limite 7.9

Projeto educacional DIO — Defesa contra Ransomware e Keyloggers.
"""

import argparse
import math
import os
import sys
from collections import Counter

# Extensões que normalmente JÁ são de alta entropia (comprimidas/criptografadas)
# e por isso geram ruído — sinalizadas, mas rotuladas como esperadas.
EXTENSOES_ALTA_ENTROPIA_ESPERADA = {
    ".zip", ".rar", ".7z", ".gz", ".bz2", ".xz", ".jpg", ".jpeg", ".png",
    ".gif", ".mp3", ".mp4", ".avi", ".mkv", ".mov", ".pdf", ".docx",
    ".xlsx", ".pptx", ".webp", ".webm", ".flac", ".ogg",
}

# Extensões comumente associadas a notas/arquivos de ransomware.
EXTENSOES_SUSPEITAS = {
    ".locked", ".crypted", ".crypt", ".enc", ".encrypted", ".cerber",
    ".locky", ".wncry", ".wcry", ".kraken", ".zepto", ".odin",
}


def entropia_shannon(dados: bytes) -> float:
    """Calcula a entropia de Shannon (bits por byte) de um bloco de bytes."""
    if not dados:
        return 0.0
    contagem = Counter(dados)
    total = len(dados)
    entropia = 0.0
    for freq in contagem.values():
        p = freq / total
        entropia -= p * math.log2(p)
    return entropia


def analisar_arquivo(caminho: str, tamanho_amostra: int):
    """Lê uma amostra do início do arquivo e retorna (entropia, tamanho)."""
    try:
        tamanho = os.path.getsize(caminho)
        with open(caminho, "rb") as f:
            amostra = f.read(tamanho_amostra)
        return entropia_shannon(amostra), tamanho
    except (OSError, PermissionError) as e:
        return None, str(e)


def formatar_tamanho(num_bytes: int) -> str:
    for unidade in ("B", "KB", "MB", "GB"):
        if num_bytes < 1024:
            return f"{num_bytes:.0f} {unidade}"
        num_bytes /= 1024
    return f"{num_bytes:.0f} TB"


def main():
    parser = argparse.ArgumentParser(
        description="Detector defensivo de arquivos possivelmente criptografados "
                    "(IoC de ransomware) via entropia de Shannon. Somente leitura."
    )
    parser.add_argument("diretorio", help="Diretório a ser analisado (recursivo).")
    parser.add_argument("--limite", type=float, default=7.8,
                        help="Limiar de entropia para alertar (0-8). Padrão: 7.8")
    parser.add_argument("--amostra", type=int, default=65536,
                        help="Bytes lidos por arquivo para a amostra. Padrão: 65536")
    args = parser.parse_args()

    if not os.path.isdir(args.diretorio):
        print(f"[ERRO] Diretório não encontrado: {args.diretorio}")
        sys.exit(1)

    print("=" * 70)
    print(" DETECTOR DE ENTROPIA — análise defensiva (somente leitura)")
    print(f" Diretório: {os.path.abspath(args.diretorio)}")
    print(f" Limiar de alerta: {args.limite} bits/byte")
    print("=" * 70)

    total = 0
    alertas = []
    suspeitos_por_extensao = []

    for raiz, _dirs, arquivos in os.walk(args.diretorio):
        for nome in arquivos:
            caminho = os.path.join(raiz, nome)
            total += 1
            ext = os.path.splitext(nome)[1].lower()

            if ext in EXTENSOES_SUSPEITAS:
                suspeitos_por_extensao.append(caminho)

            entropia, info = analisar_arquivo(caminho, args.amostra)
            if entropia is None:
                continue  # sem permissão / erro de leitura
            if entropia >= args.limite:
                esperada = ext in EXTENSOES_ALTA_ENTROPIA_ESPERADA
                alertas.append((entropia, caminho, info, esperada))

    # Relatório
    print(f"\nArquivos analisados: {total}")

    if suspeitos_por_extensao:
        print(f"\n[!] Extensões típicas de ransomware encontradas "
              f"({len(suspeitos_por_extensao)}):")
        for c in suspeitos_por_extensao:
            print(f"    - {c}")

    if alertas:
        alertas.sort(reverse=True)  # maior entropia primeiro
        print(f"\n[!] {len(alertas)} arquivo(s) com entropia >= {args.limite}:")
        print(f"    {'ENTROPIA':>8}  {'TAMANHO':>9}  ARQUIVO")
        for entropia, caminho, tamanho, esperada in alertas:
            tam = formatar_tamanho(tamanho) if isinstance(tamanho, int) else "?"
            rotulo = "  (formato de alta entropia esperado)" if esperada else "  <== VERIFICAR"
            print(f"    {entropia:>8.3f}  {tam:>9}  {caminho}{rotulo}")
    else:
        print("\n[OK] Nenhum arquivo acima do limiar de entropia.")

    print("\nObservação: alta entropia também ocorre em arquivos legitimamente")
    print("comprimidos/criptografados. Correlacione com outros IoCs (picos de I/O,")
    print("notas de resgate, mudança de extensões) antes de concluir.")


if __name__ == "__main__":
    main()

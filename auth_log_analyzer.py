#!/usr/bin/env python3
import re
import sys
from collections import Counter

THRESHOLD = 4
LOG_PATTERN = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)")

def analyze_log(file_path):
    ip_counts = Counter()
    user_counts = Counter()
    total_failures = 0

    with open(file_path, "r", encoding="utf-8") as f:
        for line in f:
            match = LOG_PATTERN.search(line)
            if match:
                user, ip = match.groups()
                ip_counts[ip] += 1
                user_counts[user] += 1
                total_failures += 1

    print("=" * 55)
    print("RELATÓRIO DE TRIAGEM SOC - LOGS DE AUTENTICAÇÃO SSH")
    print("=" * 55)
    print(f"Arquivo analisado : {file_path}")
    print(f"Total de falhas   : {total_failures}")
    print(f"Limiar de alerta  : >= {THRESHOLD} tentativas\n")

    print("[*] IPs Origem com Falhas de Autenticação:")
    for ip, count in ip_counts.most_common():
        status = "ALERTA: FORÇA BRUTA" if count >= THRESHOLD else "Monitorar"
        print(f"  - {ip:<16} | {count:>2} falhas | {status}")

    print("\n[*] Usuários Alvo Mais Visados:")
    for user, count in user_counts.most_common(5):
        print(f"  - {user:<16} | {count:>2} tentativas")
    print("=" * 55)

if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "sample_auth.log"
    analyze_log(target)

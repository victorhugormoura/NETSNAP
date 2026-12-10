# -*- coding: utf-8 -*-
"""Os nomes de coluna do DESCRIBE do WANGuard, como o awk do WT() os monta.

O identificador entra entre crases na consulta e o MySQL não tem o modo
somente leitura do SQLite: um nome de coluna hostil não pode chegar ao SQL.
O awk é extraído do próprio DEF_Q_WANGUARD e executado com um DESCRIBE falso.

uso: python3 test_wan_guard_awk.py [netsnap.py a testar]
Sem awk no PATH, sai 0 e avisa (o CI Linux sempre tem).

Copyright (c) 2026 Victor Hugo R. Moura (VHRMO3) / Infinity Consulting
Licenciado sob a licença MIT.
"""
import importlib.util
import os
import re
import shutil
import subprocess
import sys

AQUI = os.path.dirname(os.path.abspath(__file__))


def carregar(caminho, nome):
    sys.path.insert(0, os.path.dirname(os.path.abspath(caminho)))
    sys.path.insert(1, os.path.join(AQUI, ".."))
    spec = importlib.util.spec_from_file_location(nome, caminho)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# DESCRIBE de uma tabela com uma coluna normal e uma hostil.
DESCRIBE = (
    "Field\tType\tNull\tKey\tDefault\tExtra\n"
    "id\tint(11)\tNO\tPRI\tNULL\t\n"
    "nome`; DROP TABLE x; --\tvarchar(40)\tYES\t\tNULL\t\n"
    "primeiro_ip\tvarbinary(16)\tYES\t\tNULL\t\n"
)


def programa_awk(texto):
    """Recorta o programa entre `awk -v F=...` e o ` | sed` seguinte."""
    m = re.search(r"awk -v F=\"\$\{3:-\}\" '(.*?)' \| sed ", texto, re.S)
    if not m:
        raise AssertionError("awk do WT() não encontrado em DEF_Q_WANGUARD")
    return m.group(1)


def main():
    alvo = sys.argv[1] if len(sys.argv) > 1 else os.path.join(AQUI, "..", "netsnap.py")
    ns = carregar(alvo, "ns_wanguard")
    falhas = []

    prog = programa_awk(ns.DEF_Q_WANGUARD)

    if not shutil.which("awk"):
        print("AVISO: sem awk no PATH; teste do WT() não executado")
        return 0

    r = subprocess.run(["awk", "-v", "F=", prog], input=DESCRIBE,
                       capture_output=True, text=True)
    if r.returncode != 0:
        falhas.append(f"awk falhou: {r.stderr.strip()}")
    else:
        saida = r.stdout.strip()
        # O shell faz `sed 's/,$//'` logo depois do awk.
        saida = re.sub(r",$", "", saida)
        if "DROP TABLE" in saida:
            falhas.append(f"nome de coluna hostil passou: {saida!r}")
        if "`id`" not in saida:
            falhas.append(f"coluna normal perdida: {saida!r}")
        # Binário vira INET6_NTOA (regra de IP do WANGuard).
        if "INET6_NTOA(`primeiro_ip`)" not in saida:
            falhas.append(f"coluna binária não convertida: {saida!r}")
        # As colunas saem separadas por vírgula, sem a vírgula final.
        if saida.endswith(","):
            falhas.append(f"vírgula final: {saida!r}")

    if falhas:
        print(f"FALHOU: {len(falhas)} verificação(ões) do WT()")
        for f in falhas:
            print("  " + f)
        return 1
    print("OK: WT() ignora nome de coluna hostil, mantém id e converte binário")
    return 0


if __name__ == "__main__":
    sys.exit(main())

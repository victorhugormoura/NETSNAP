# -*- coding: utf-8 -*-
"""Índice da coleta: o motivo de falha de um host é sanitizado.

A exceção do Telnet carrega os últimos caracteres da janela do equipamento e
pode trazer a senha ecoada. O índice consolidado é distribuído junto com os
snapshots, então ele passa pela mesma remoção de dado sensível.

uso: python3 test_indice.py [netsnap.py a testar]
     (padrão: o netsnap.py da raiz do repositório)
Sai com código 1 se alguma verificação falhar.

Copyright (c) 2026 Victor Hugo R. Moura (VHRMO3) / Infinity Consulting
Licenciado sob a licença MIT.
"""
import importlib.util
import os
import sys
import tempfile

AQUI = os.path.dirname(os.path.abspath(__file__))


def carregar(caminho, nome):
    sys.path.insert(0, os.path.dirname(os.path.abspath(caminho)))
    sys.path.insert(1, os.path.join(AQUI, ".."))
    spec = importlib.util.spec_from_file_location(nome, caminho)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main():
    alvo = sys.argv[1] if len(sys.argv) > 1 else os.path.join(AQUI, "..", "netsnap.py")
    ns = carregar(alvo, "ns_indice")
    falhas = []

    with tempfile.TemporaryDirectory() as pasta:
        ns.PASTA_SAIDA = pasta
        resultados = [
            ("192.0.2.1", True, os.path.join(pasta, "sw1.md"), "sw1"),
            # O motivo repete o que a exceção do Telnet traz da janela: senha
            # ecoada, uma community e um '|' que quebraria a tabela.
            ("192.0.2.2", False,
             "credenciais recusadas: senha=Zz9SegredoIndice99 | "
             "snmp community add name=ACMEindice77", "olt2"),
        ]
        caminho = ns.escrever_indice(resultados, "completo", 12.0)
        if not caminho:
            falhas.append("escrever_indice não criou arquivo")
        else:
            with open(caminho, encoding="utf-8") as f:
                texto = f.read()
            for vaz in ("Zz9SegredoIndice99", "ACMEindice77"):
                if vaz in texto:
                    falhas.append(f"índice: {vaz!r} sobreviveu em {texto!r}")
            linha = next((l for l in texto.splitlines() if "192.0.2.2" in l), "")
            if linha.count("|") != 3:
                falhas.append(f"índice: motivo quebrou a tabela: {linha!r}")
            if "192.0.2.1" not in texto or "sw1" not in texto:
                falhas.append(f"índice perdeu host coletado: {texto!r}")

    if falhas:
        print(f"FALHOU: {len(falhas)} verificação(ões) do índice")
        for f in falhas:
            print("  " + f)
        return 1
    print("OK: índice da coleta (motivo sanitizado, host preservado)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

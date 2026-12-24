# -*- coding: utf-8 -*-
"""Endurecimento: teto global de alvos e senha do askpass fora do ambiente.

- montar_alvos() não pode montar a lista inteira antes de recusar: com várias
  redes grandes o processo esgotava a memória antes da confirmação.
- a senha do SSH askpass não pode ir em variável de ambiente (legível em
  /proc/<pid>/environ): vai num arquivo 0600, lido e apagado pelo askpass.

uso: python3 test_endurecimento.py [netsnap.py] [netsnap_transporte.py]
Sai com código 1 se alguma verificação falhar.

Copyright (c) 2026 Victor Hugo R. Moura (VHRMO3) / Infinity Consulting
Licenciado sob a licença MIT.
"""
import importlib.util
import io
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

AQUI = os.path.dirname(os.path.abspath(__file__))


def carregar(caminho, nome):
    sys.path.insert(0, os.path.dirname(os.path.abspath(caminho)))
    sys.path.insert(1, os.path.join(AQUI, ".."))
    spec = importlib.util.spec_from_file_location(nome, caminho)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TesteTetoDeAlvos(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ns = carregar(os.path.join(AQUI, "..", "netsnap.py"), "ns_teto")

    def test_duas_redes_grandes_sao_recusadas(self):
        # 2 x /20 = 8 188 alvos, acima do teto de 4 096.
        saida = io.StringIO()
        with redirect_stdout(saida):
            alvos = self.ns.montar_alvos(["10.0.0.0/20", "10.16.0.0/20"], 22)
        self.assertEqual(alvos, [])
        self.assertIn("NETSNAP_MAX_ALVOS", saida.getvalue())

    def test_teto_configuravel_por_ambiente(self):
        antigo = os.environ.get("NETSNAP_MAX_ALVOS")
        os.environ["NETSNAP_MAX_ALVOS"] = "100000"
        try:
            # Uma /22 (1 022 hosts) fica abaixo de 256? Não: a confirmação
            # pediria entrada. Reduz para /24, que nem chega a perguntar.
            alvos = self.ns.montar_alvos(["10.9.0.0/24"], 22)
        finally:
            if antigo is None:
                os.environ.pop("NETSNAP_MAX_ALVOS", None)
            else:
                os.environ["NETSNAP_MAX_ALVOS"] = antigo
        self.assertEqual(len(alvos), 254)

    def test_soma_de_entradas_pequenas(self):
        alvos = self.ns.montar_alvos(["10.9.0.0/30", "10.9.0.0/30"], 22)
        # /30 tem 2 hosts úteis e a repetição é deduplicada.
        self.assertEqual(len(alvos), 2)


class TesteAskpass(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tr = carregar(os.path.join(AQUI, "..", "netsnap_transporte.py"),
                          "nt_askpass")

    def test_senha_em_arquivo_0600_e_apagada(self):
        with tempfile.TemporaryDirectory() as pasta:
            recusa, segredo, script = self.tr._preparar_askpass(
                pasta, "S3nh4 com espaço & $imbolo")
            self.assertTrue(os.path.exists(segredo))
            self.assertTrue(os.path.exists(script))
            self.assertTrue(recusa.endswith(".recusada"))
            if os.name == "posix":
                self.assertEqual(os.stat(segredo).st_mode & 0o777, 0o600,
                                 "arquivo da senha deveria ser 0600")
                r = subprocess.run(["/bin/sh", script], capture_output=True)
            else:
                r = subprocess.run(["cmd", "/c", script], capture_output=True)
            self.assertEqual(r.stdout.decode("utf-8"),
                             "S3nh4 com espaço & $imbolo", r.stderr)
            self.assertFalse(os.path.exists(segredo),
                             "o askpass deveria apagar o arquivo da senha")

    def test_senha_nao_entra_no_ambiente(self):
        # Nenhuma das variáveis do processo filho pode conter a senha.
        with tempfile.TemporaryDirectory() as pasta:
            senha = "NuncaNoAmbiente99"
            _, segredo, _ = self.tr._preparar_askpass(pasta, senha)
            with open(segredo, encoding="utf-8") as f:
                self.assertEqual(f.read(), senha)
            for chave, valor in os.environ.items():
                self.assertNotIn(senha, valor, f"senha em {chave}")


if __name__ == "__main__":
    unittest.main()

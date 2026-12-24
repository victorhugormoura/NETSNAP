# -*- coding: utf-8 -*-
"""Registro da chave SSH do equipamento: escrita endurecida.

O arquivo de chaves é criado 0600, o modo é reaplicado também quando ele já
existia e um link simbólico no lugar dele não recebe a chave.

uso: python3 test_chave_append.py [netsnap.py a testar]
Sai com código 1 se alguma verificação falhar.

Copyright (c) 2026 Victor Hugo R. Moura (VHRMO3) / Infinity Consulting
Licenciado sob a licença MIT.
"""
import importlib.util
import base64
import os
import sys
import tempfile
import unittest

AQUI = os.path.dirname(os.path.abspath(__file__))
# Base64 válido (o paramiko confere a decodificação ao reler o arquivo); o
# conteúdo não precisa ser uma chave de verdade para este teste.
_B64 = base64.b64encode(b"\x00" * 51).decode("ascii")


def carregar(caminho, nome):
    sys.path.insert(0, os.path.dirname(os.path.abspath(caminho)))
    sys.path.insert(1, os.path.join(AQUI, ".."))
    spec = importlib.util.spec_from_file_location(nome, caminho)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ChaveFalsa:
    def get_name(self):
        return "ssh-ed25519"

    def get_base64(self):
        return _B64


class TransporteFalso:
    def __init__(self, chave):
        self.chave = chave

    def get_remote_server_key(self):
        return self.chave


class PreFalso:
    def __init__(self, chave):
        self.chave = chave

    def get_transport(self):
        return TransporteFalso(self.chave)


class ConexaoFalsa:
    def __init__(self, chave=None):
        self.remote_conn_pre = PreFalso(chave or ChaveFalsa())


class TesteRegistroChave(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        alvo = sys.argv[1] if __name__ == "__main__" and len(sys.argv) > 1 else os.path.join(AQUI, "..", "netsnap.py")
        cls.ns = carregar(alvo, "ns_chave_append")

    def setUp(self):
        self.pasta = tempfile.TemporaryDirectory()
        self.arquivo = os.path.join(self.pasta.name, ".netsnap_known_hosts")
        self.ns.ARQUIVO_CHAVES_SSH = self.arquivo

    def tearDown(self):
        self.pasta.cleanup()

    def linhas(self):
        with open(self.arquivo, encoding="ascii") as f:
            return f.read().splitlines()

    def test_grava_e_acrescenta(self):
        self.ns.registrar_chave_ssh(ConexaoFalsa(), "192.0.2.1", 22)
        self.ns.registrar_chave_ssh(ConexaoFalsa(), "192.0.2.2", 22)
        self.assertEqual(len(self.linhas()), 2, self.linhas())

    def test_modo_0600_mesmo_existente(self):
        with open(self.arquivo, "w", encoding="ascii"):
            pass
        if os.name == "posix":
            os.chmod(self.arquivo, 0o644)
        self.ns.registrar_chave_ssh(ConexaoFalsa(), "192.0.2.3", 22)
        if os.name == "posix":
            modo = os.stat(self.arquivo).st_mode & 0o777
            self.assertEqual(modo, 0o600, oct(modo))
        else:
            self.assertEqual(len(self.linhas()), 1)

    def test_link_simbolico_nao_recebe_chave(self):
        if not getattr(os, "O_NOFOLLOW", 0):
            # Sem O_NOFOLLOW (Windows) o open segue o link; a proteção vale no
            # POSIX, onde o arquivo de chaves e o 0600 importam.
            self.skipTest("plataforma sem O_NOFOLLOW")
        alvo = os.path.join(self.pasta.name, "alvo.txt")
        with open(alvo, "w", encoding="ascii") as f:
            f.write("intacto\n")
        try:
            os.symlink(alvo, self.arquivo)
        except (OSError, NotImplementedError):
            self.skipTest("symlink sem privilégio nesta máquina")
        self.ns.registrar_chave_ssh(ConexaoFalsa(), "192.0.2.4", 22)
        with open(alvo, encoding="ascii") as f:
            self.assertEqual(f.read(), "intacto\n")


if __name__ == "__main__":
    unittest.main()

# -*- coding: utf-8 -*-
"""Testes da conferência da chave SSH e da recusa de login no Telnet.

Os casos usam arquivos temporários e exceções do próprio Netmiko; nenhuma
conexão de rede é feita.

uso: python3 testes/test_chave_ssh.py
"""
import os
import sys
import tempfile
import unittest
from unittest import mock

from netmiko.exceptions import NetmikoAuthenticationException

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import netsnap as ns  # noqa: E402


class ChavesConhecidas(unittest.TestCase):
    def setUp(self):
        self.pasta = tempfile.mkdtemp(prefix="netsnap_chaves_")
        self.arquivo = os.path.join(self.pasta, "known_hosts")
        self.patch = mock.patch.object(ns, "ARQUIVO_CHAVES_SSH", self.arquivo)
        self.patch.start()

    def tearDown(self):
        self.patch.stop()

    def test_arquivo_ausente_e_primeiro_acesso(self):
        # Sem arquivo, o TOFU continua valendo: chave vazia e modo não estrito.
        self.assertEqual(len(ns._chaves_conhecidas()), 0)
        self.assertFalse(ns.opcoes_chave_ssh("192.0.2.1", 22)["ssh_strict"])

    def test_arquivo_ilegivel_falha_fechada(self):
        # Existe, mas não pode ser lido como arquivo (permissão, diretório,
        # disco): a conexão para antes de enviar a senha.
        os.mkdir(self.arquivo)
        with self.assertRaises(ns.ChaveSSHIlegivel):
            ns._chaves_conhecidas()
        with self.assertRaises(ns.ChaveSSHIlegivel):
            ns.opcoes_chave_ssh("192.0.2.1", 22)

    def test_linha_malformada_falha_fechada(self):
        with open(self.arquivo, "w", encoding="ascii") as f:
            f.write("linha que nao e chave\n")
        with self.assertRaises(ns.ChaveSSHIlegivel):
            ns.opcoes_chave_ssh("192.0.2.1", 22)

    def test_arquivo_valido_entra_em_modo_estrito(self):
        # Chave sintética: só interessa a linha existir e casar o nome.
        with open(self.arquivo, "w", encoding="ascii") as f:
            f.write("192.0.2.1 ssh-ed25519 "
                    "AAAAC3NzaC1lZDI1NTE5AAAAICFpP9ZoxFIhoM5Nstzm3Hr0+Cs3FW+f"
                    "Jb82m0/e6Tqm\n")
        opcoes = ns.opcoes_chave_ssh("192.0.2.1", 22)
        self.assertTrue(opcoes["ssh_strict"])
        self.assertTrue(opcoes["alt_host_keys"])
        self.assertEqual(opcoes["alt_key_file"], self.arquivo)


class RecusaNoTelnet(unittest.TestCase):
    def test_recusa_explicita_propaga_sem_tentar_outro_perfil(self):
        with mock.patch.object(ns, "abrir_conexao",
                               side_effect=ns.RecusaLoginTelnet("recusado")):
            with self.assertRaises(ns.RecusaLoginTelnet):
                ns.confirmar_plataforma("192.0.2.1", "u", "s", 23,
                                        "huawei_smartax", protocolo="telnet")

    def test_falha_comum_de_driver_nao_propaga_no_telnet(self):
        # Sem sinal explícito de recusa, o Netmiko pode ter escolhido o driver
        # errado: a detecção continua tentando os outros perfis.
        with mock.patch.object(
                ns, "abrir_conexao",
                side_effect=NetmikoAuthenticationException("sem sinal")):
            self.assertFalse(ns.confirmar_plataforma(
                "192.0.2.1", "u", "s", 23, "huawei_smartax",
                protocolo="telnet"))

    def test_recusa_no_telnet_e_autenticacao_para_o_lote(self):
        # O lote marca a falha como autenticação, sem apagar o resultado dos
        # outros hosts.
        self.assertTrue(issubclass(ns.RecusaLoginTelnet,
                                   NetmikoAuthenticationException))


if __name__ == "__main__":
    unittest.main()

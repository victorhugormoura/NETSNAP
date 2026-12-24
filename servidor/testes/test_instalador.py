"""Troca de versão no instalar.sh: nenhuma versão guardada é apagada.

Roda o instalador inteiro no modo "Atualizar", com as pastas do sistema
trocadas por uma pasta temporária e os comandos do sistema (apt-get, systemctl,
chown...) por versões falsas. Não precisa de root e não toca nesta máquina.

Uso: python3 test_instalador.py            (INSTALADOR=arquivo testa outra versão)

Copyright (c) 2026 Victor Hugo R. Moura (VHRMO3) / Infinity Consulting
Licenciado sob a licença MIT.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

AQUI = os.path.dirname(os.path.abspath(__file__))
INSTALADOR = os.environ.get("INSTALADOR", os.path.join(AQUI, "..", "instalar.sh"))
DESINSTALADOR = os.path.join(AQUI, "..", "desinstalar.sh")

FALSOS = {
    "id": 'case "$*" in "-u") echo 0;; "-g netsnap") echo 1000;; esac',
    "apt-get": "",
    "systemctl": "",
    "journalctl": "",
    "chown": "",
    "sysctl": "",
    "sleep": "",
    "a2dissite": "",
    # install de verdade, sem trocar o dono
    "install": 'set -- "$@"; n=$#; while [ "$n" -gt 0 ]; do a=$1; shift; n=$((n-1)); '
               'case "$a" in -o|-g) shift; n=$((n-1));; *) set -- "$@" "$a";; esac; done; '
               "exec /usr/bin/install \"$@\"",
    "df": "printf 'x\\n/dev/x 1 1 1 %s%% /\\n' \"${DISCO:-10}\"",
}
# O python do venv: responde às conferências do serviço e do HTTPS e ao netsnapctl.
VENV_PYTHON = """#!/bin/sh
case "$2" in
  -c) exec {python} "$@" ;;
  */netsnapctl.py) case "$3" in usuario) exit 3 ;; *) exit 0 ;; esac ;;
  -) cat >/dev/null; [ $# -gt 2 ] && exit 0; exit "${{SAUDE:-0}}" ;;
esac
"""


@unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("bash"), "só em Linux")
class TesteTrocaDeVersao(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.bin = os.path.join(self.t, "bin")
        self.raiz = os.path.join(self.t, "opt")
        self.pacote = os.path.join(self.t, "pacote")
        for p in ("bin", "etc", "dados", "opt/venv/bin", "pacote/app", "sysctl.d"):
            os.makedirs(os.path.join(self.t, p))
        for nome, corpo in FALSOS.items():
            self.executavel(os.path.join(self.bin, nome), "#!/bin/sh\n%s\n" % corpo)
        # O mesmo Python dos dois lados: com versões diferentes o instalador refaz o venv.
        self.executavel(os.path.join(self.bin, "python3"), '#!/bin/sh\nexec %s "$@"\n' % sys.executable)
        self.executavel(os.path.join(self.raiz, "venv/bin/python"), VENV_PYTHON.format(python=sys.executable))
        self.executavel(os.path.join(self.raiz, "venv/bin/pip"), "#!/bin/sh\n")
        self.gravar("etc/instalacao.conf", "[instalacao]\nservidor_web = nginx\ncertificado = ca-interna\nnomes = teste\n")
        for f in ("LEIA-ME.md", "requirements.lock", "desinstalar.sh"):
            self.gravar("pacote/" + f, "x\n")
        self.gravar("pacote/instalar.sh", self.adaptar(INSTALADOR))
        self.relogio = 0

    def tearDown(self):
        shutil.rmtree(self.t)

    def adaptar(self, caminho):
        with open(caminho, encoding="utf-8") as f:
            texto = f.read()
        for antigo, novo in (
                (r"(?m)^PREFIXO=.*$", "PREFIXO=" + self.raiz),
                (r"(?m)^ETC=.*$", "ETC=%s/etc" % self.t),
                (r"(?m)^DADOS=.*$", "DADOS=%s/dados" % self.t),
                (r"(?m)^CTL=.*$", "CTL=%s/netsnapctl" % self.t),
                (r"(?m)^export PATH=", "export PATH=%s:" % self.bin)):
            texto, n = re.subn(antigo, lambda _: novo, texto)
            self.assertEqual(n, 1, antigo)
        texto = texto.replace("/etc/sysctl.d", self.t + "/sysctl.d")
        # Nada além do que foi trocado acima pode apontar para a instalação real.
        self.assertNotRegex(texto, r"/opt/netsnap|/var/lib/netsnap/")
        return texto

    def gravar(self, rel, texto):
        with open(os.path.join(self.t, rel), "w", encoding="utf-8") as f:
            f.write(texto)

    def executavel(self, caminho, texto):
        with open(caminho, "w", encoding="utf-8") as f:
            f.write(texto)
        os.chmod(caminho, 0o755)

    def atualizar(self, versao, **ambiente):
        """Instala a versão pedida, num segundo diferente da anterior."""
        self.relogio += 1
        self.executavel(os.path.join(self.bin, "date"),
                        "#!/bin/sh\necho 20260101-0000%02d\n" % self.relogio)
        self.gravar("pacote/VERSAO", versao + "\n")
        self.gravar("pacote/app/versao.txt", versao + "\n")
        r = subprocess.run(["bash", os.path.join(self.t, "pacote/instalar.sh")], input="1\n",
                           env=dict(os.environ, **ambiente), stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, universal_newlines=True, timeout=120)
        return r.returncode, r.stdout

    def no_ar(self):
        return self.versao_de("app")

    def versao_de(self, pasta):
        with open(os.path.join(self.raiz, pasta, "versao.txt"), encoding="utf-8") as f:
            return f.read().strip()

    def guardadas(self, prefixo="app.anterior"):
        return sorted(self.versao_de(p) for p in os.listdir(self.raiz) if p.startswith(prefixo))

    def test_nenhuma_versao_anterior_some(self):
        # Sobra de uma versão antiga do instalador, com nome fixo: também fica.
        os.makedirs(os.path.join(self.raiz, "app.anterior"))
        self.gravar("opt/app.anterior/versao.txt", "0.9\n")
        for v in ("1.0", "1.1", "1.2", "1.3"):
            rc, saida = self.atualizar(v)
            self.assertEqual(rc, 0, saida)
        self.assertEqual(self.no_ar(), "1.3")
        self.assertEqual(self.guardadas(), ["0.9", "1.0", "1.1", "1.2"])
        self.assertIn("Versões guardadas: 4 em " + self.raiz, saida)
        self.assertNotIn("Nenhuma foi apagada", saida)

    def test_versao_que_nao_sobe_fica_guardada_e_a_anterior_volta(self):
        self.atualizar("1.0")
        self.atualizar("1.1")
        for v in ("2.0", "2.1"):
            rc, saida = self.atualizar(v, SAUDE="1")
            self.assertNotEqual(rc, 0)
            self.assertIn("voltando à anterior", saida)
            self.assertEqual(self.no_ar(), "1.1", saida)
        self.assertEqual(self.guardadas(), ["1.0"])
        self.assertEqual(self.guardadas("app.falhou-"), ["2.0", "2.1"])

    def test_aviso_de_disco_nao_impede_nem_apaga(self):
        self.atualizar("1.0")
        rc, saida = self.atualizar("1.1", DISCO="91")
        self.assertEqual(rc, 0, saida)
        self.assertIn("disco em 91%", saida)
        self.assertIn("Nenhuma foi apagada", saida)
        self.assertEqual((self.no_ar(), self.guardadas()), ("1.1", ["1.0"]))

    def test_sem_espaco_para_a_versao_nova_nada_e_trocado(self):
        self.atualizar("1.0")
        self.executavel(os.path.join(self.bin, "cp"), "#!/bin/sh\necho 'sem espaço' >&2\nexit 1\n")
        rc, saida = self.atualizar("1.1")
        self.assertNotEqual(rc, 0, saida)
        self.assertEqual((self.no_ar(), self.guardadas()), ("1.0", []))

    def test_desinstalar_mantem_as_versoes_guardadas(self):
        with open(DESINSTALADOR, encoding="utf-8") as f:
            texto = f.read()
        trecho = re.search(r"(?ms)^if \[ -d /opt/netsnap \]; then\n.*?^fi$", texto)
        self.assertIsNotNone(trecho)
        self.atualizar("1.0")
        self.atualizar("1.1")
        r = subprocess.run(["bash", "-euc", trecho.group(0).replace("/opt/netsnap", self.raiz)],
                           stdout=subprocess.PIPE, universal_newlines=True)
        self.assertEqual(r.returncode, 0)
        self.assertIn("mantidas", r.stdout)
        self.assertEqual(self.guardadas(), ["1.0"])
        self.assertEqual([p for p in os.listdir(self.raiz) if not p.startswith("app.anterior-")], [])


if __name__ == "__main__":
    unittest.main(verbosity=1)

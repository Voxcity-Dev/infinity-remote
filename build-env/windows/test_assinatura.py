#!/usr/bin/env python3
"""Testes unitarios para build-env/windows/assinatura.py (Card VoxPlan #51345)."""

from __future__ import annotations

import os
import stat
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import assinatura  # noqa: E402


SAIDA_SIGNTOOL_OK = textwrap.dedent(
    """\
    Verifying: infinity-remote-1.4.9-x86_64-prod.exe

    Signature Index: 0 (Primary Signature)
    Hash of file (sha256): 1234567890ABCDEF

    Signing Certificate Chain:
        Issued to: SSL.com Root Certification Authority RSA
        Issued to: SSL.com Code Signing Intermediate CA RSA R1
        Issued to: Voxcity Tecnologia Ltda
        Expires:   Thu Mar 01 23:59:59 2028

    The signature is timestamped: Sun Dec 06 23:10:00 2026
    Timestamp Verified by:
        Issued to: SSL.com Root Certification Authority RSA
        Issued to: SSL.com Timestamping Issuing RSA CA R1
        Issued to: SSL.com Timestamping Unit 2026 E1

    Successfully verified: infinity-remote-1.4.9-x86_64-prod.exe

    Number of files successfully Verified: 1
    Number of warnings: 0
    Number of errors: 0
    """
)


def _criar_signtool_falso(pasta: Path, rc: int, saida: str) -> Path:
    script = pasta / "signtool-fake.py"
    script.write_text(
        f"#!/usr/bin/env python3\nimport sys\nprint({saida!r})\nsys.exit({rc})\n",
        encoding="utf-8",
    )
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return script


class TestListarAlvos(unittest.TestCase):
    def _montar_dist(self, raiz: Path) -> Path:
        dist = raiz / "rustdesk"
        (dist / "usbmmidd_v2").mkdir(parents=True)
        (dist / "drivers" / "RustDeskPrinterDriver").mkdir(parents=True)
        (dist / "data").mkdir(parents=True)

        for rel in (
            "rustdesk.exe",
            "librustdesk.dll",
            "dylib_virtual_display.dll",
            "WindowInjection.dll",
            "flutter_windows.dll",
            "window_manager_plugin.dll",
            "data/app.so",
            "usbmmidd_v2/usbmmidd.dll",
            "usbmmidd_v2/helper.exe",
            "drivers/RustDeskPrinterDriver/printer.dll",
            "drivers/RustDeskPrinterDriver/setup.exe",
        ):
            (dist / rel).write_bytes(b"MZ-stub")
        return dist

    def test_modo_minimo_seleciona_apenas_binarios_core(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dist = self._montar_dist(Path(tmp))
            alvos = [p.name for p in assinatura.listar_alvos_internos(dist, modo="minimo")]
            self.assertEqual(
                alvos,
                [
                    "dylib_virtual_display.dll",
                    "librustdesk.dll",
                    "rustdesk.exe",
                    "WindowInjection.dll",
                ],
            )

    def test_modo_completo_ignora_drivers_de_terceiros(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dist = self._montar_dist(Path(tmp))
            alvos = [
                p.relative_to(dist).as_posix()
                for p in assinatura.listar_alvos_internos(dist, modo="completo")
            ]
            self.assertIn("rustdesk.exe", alvos)
            self.assertIn("flutter_windows.dll", alvos)
            self.assertIn("window_manager_plugin.dll", alvos)
            self.assertFalse(any("usbmmidd_v2" in a for a in alvos))
            self.assertFalse(any("RustDeskPrinterDriver" in a for a in alvos))
            self.assertFalse(any(a.endswith(".so") for a in alvos))

    def test_falha_se_binario_obrigatorio_faltar(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp) / "rustdesk"
            dist.mkdir()
            (dist / "rustdesk.exe").write_bytes(b"MZ")
            with self.assertRaises(FileNotFoundError):
                assinatura.listar_alvos_internos(dist, modo="minimo")


class TestNomeArtefato(unittest.TestCase):
    def test_prod_assinado_remove_sufixo_unsigned(self) -> None:
        self.assertEqual(
            assinatura.nome_artefato("1.4.9", "prod", "exe", assinado=True),
            "infinity-remote-1.4.9-x86_64-prod.exe",
        )
        self.assertEqual(
            assinatura.nome_artefato("1.4.9", "prod", "msi", assinado=True),
            "infinity-remote-1.4.9-x86_64-prod.msi",
        )

    def test_prod_sem_assinatura_falha_duro(self) -> None:
        with self.assertRaises(ValueError) as ctx:
            assinatura.nome_artefato("1.4.9", "prod", "exe", assinado=False)
        self.assertIn("ambiente=prod", str(ctx.exception))

    def test_homolog_permite_unsigned_e_assinado(self) -> None:
        self.assertEqual(
            assinatura.nome_artefato("1.4.9", "homolog", "exe", assinado=False),
            "infinity-remote-1.4.9-x86_64-homolog-unsigned.exe",
        )
        self.assertEqual(
            assinatura.nome_artefato("1.4.9", "homolog", "msi", assinado=True),
            "infinity-remote-1.4.9-x86_64-homolog.msi",
        )


class TestVerificarAssinatura(unittest.TestCase):
    def test_verifica_com_sucesso_editor_e_timestamp(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp)
            exe = raiz / "infinity-remote-1.4.9-x86_64-prod.exe"
            exe.write_bytes(b"MZ-signed-payload")
            fake = _criar_signtool_falso(raiz, rc=0, saida=SAIDA_SIGNTOOL_OK)

            res = assinatura.verificar_arquivo(
                exe, signtool=str(fake), editor_esperado="Voxcity"
            )
            self.assertEqual(res["editor"], "Voxcity Tecnologia Ltda")
            self.assertIn("2026", str(res["timestamp"]))
            self.assertIn("Timestamping", str(res["timestamper"]))
            self.assertEqual(len(str(res["sha256"])), 64)

    def test_falha_quando_signtool_retorna_aviso_rc_2_sem_timestamp(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp)
            exe = raiz / "app.exe"
            exe.write_bytes(b"MZ")
            fake = _criar_signtool_falso(
                raiz,
                rc=2,
                saida="SignTool Warning: Signing Cert chain valid, but file is not timestamped.",
            )
            with self.assertRaises(RuntimeError) as ctx:
                assinatura.verificar_arquivo(exe, signtool=str(fake))
            self.assertIn("rc=2", str(ctx.exception))

    def test_falha_quando_editor_diverge(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp)
            exe = raiz / "app.exe"
            exe.write_bytes(b"MZ")
            fake = _criar_signtool_falso(raiz, rc=0, saida=SAIDA_SIGNTOOL_OK)
            with self.assertRaises(RuntimeError) as ctx:
                assinatura.verificar_arquivo(
                    exe, signtool=str(fake), editor_esperado="Outra Empresa"
                )
            self.assertIn("editor inesperado", str(ctx.exception))

    def test_falha_quando_saida_nao_tem_timestamp_verificado(self) -> None:
        sem_ts = "\n".join(
            l for l in SAIDA_SIGNTOOL_OK.splitlines() if "timestamp" not in l.lower()
        )
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp)
            exe = raiz / "app.exe"
            exe.write_bytes(b"MZ")
            fake = _criar_signtool_falso(raiz, rc=0, saida=sem_ts)
            with self.assertRaises(RuntimeError) as ctx:
                assinatura.verificar_arquivo(exe, signtool=str(fake))
            self.assertIn("timestamp", str(ctx.exception))

    def test_cli_retorna_1_para_prod_sem_assinatura(self) -> None:
        rc = assinatura.main(
            [
                "nome-artefato",
                "--versao",
                "1.4.9",
                "--ambiente",
                "prod",
                "--ext",
                "exe",
                "--assinado",
                "false",
            ]
        )
        self.assertEqual(rc, 1)

    def test_cross_certificate_chain_nao_sobrescreve_editor(self) -> None:
        saida_com_cross = (
            SAIDA_SIGNTOOL_OK
            + "\nCross Certificate Chain:\n    Issued to: Microsoft Code Verification Root\n"
        )
        meta = assinatura.extrair_metadados_signtool(saida_com_cross)
        self.assertEqual(meta["editor"], "Voxcity Tecnologia Ltda")

    def test_preparar_pkcs11_usa_barras_normais(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp)
            dll = raiz / "ssign_pkcs11.dll"
            dll.write_bytes(b"MZ")
            cfg = raiz / "out" / "pkcs11.cfg"
            assinatura.preparar_pkcs11_cfg(dll, cfg)
            texto = cfg.read_text(encoding="utf-8")
            self.assertIn("name = ssign\n", texto)
            self.assertIn("library = ", texto)
            self.assertNotIn("\\", texto)

    def test_conferir_saida_rejeita_unsigned_em_build_assinado(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pasta = Path(tmp)
            (pasta / "infinity-remote-1.4.9-x86_64-prod.exe").write_bytes(b"MZ")
            (pasta / "infinity-remote-1.4.9-x86_64-prod.msi").write_bytes(b"MSI")
            arqs = assinatura.conferir_saida(pasta, "1.4.9", "prod", assinado=True)
            self.assertEqual(len(arqs), 2)

            (pasta / "infinity-remote-1.4.9-x86_64-prod-unsigned.exe").write_bytes(b"MZ")
            with self.assertRaises(RuntimeError) as ctx:
                assinatura.conferir_saida(pasta, "1.4.9", "prod", assinado=True)
            self.assertIn("-unsigned", str(ctx.exception))

    def test_ordenacao_versao_windows_kit(self) -> None:
        self.assertGreater(
            assinatura._versao_windows_kit(
                r"C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe"
            ),
            assinatura._versao_windows_kit(
                r"C:\Program Files (x86)\Windows Kits\10\bin\10.0.9999.0\x64\signtool.exe"
            ),
        )


if __name__ == "__main__":
    unittest.main()

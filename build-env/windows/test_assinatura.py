#!/usr/bin/env python3
"""Testes unitarios para build-env/windows/assinatura.py (Card VoxPlan #51345)."""

from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import assinatura  # noqa: E402


SAIDA_SIGNTOOL_OK = textwrap.dedent(
    """\
    Verifying: infinity-remote-1.4.9-x86_64-prod.exe

    Signature Index: 0 (Primary Signature)
    Hash of file (sha256): 1234567890ABCDEF

    Signing Certificate Chain:
        Issued to: Certum Trusted Network CA 2
        Issued to: Certum Code Signing 2021 CA
        Issued to: Voxcity Tecnologia Ltda
        Expires:   Thu Mar 01 23:59:59 2028

    The signature is timestamped: Sun Dec 06 23:10:00 2026
    Timestamp Verified by:
        Issued to: Certum Trusted Network CA 2
        Issued to: Certum Timestamping 2021 CA
        Issued to: Certum Timestamp 2026

    Successfully verified: infinity-remote-1.4.9-x86_64-prod.exe

    Number of files successfully Verified: 1
    Number of warnings: 0
    Number of errors: 0
    """
)


def _criar_signtool_falso(pasta: Path, rc: int, saida: str) -> tuple[Path, Path]:
    """Cria um signtool falso executavel no Linux/macOS e no Windows (.cmd) registrando argv."""
    registro_argv = pasta / "signtool-argv.json"
    script_py = pasta / "signtool-fake.py"
    script_py.write_text(
        f"#!{sys.executable}\n"
        "import json, pathlib, sys\n"
        f"pathlib.Path({str(registro_argv)!r}).write_text(json.dumps(sys.argv[1:]), encoding='utf-8')\n"
        f"print({saida!r})\n"
        f"sys.exit({rc})\n",
        encoding="utf-8",
    )
    if os.name == "nt":
        wrapper = pasta / "signtool-fake.cmd"
        wrapper.write_text(
            f'@echo off\r\n"{sys.executable}" "{script_py}" %*\r\n',
            encoding="utf-8",
        )
        return wrapper, registro_argv

    script_py.chmod(script_py.stat().st_mode | stat.S_IEXEC)
    return script_py, registro_argv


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

    def test_cli_listar_cria_pasta_pai_e_grava_saida_lista(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp)
            dist = self._montar_dist(raiz)
            saida = raiz / "subpasta" / "alvos.txt"
            rc = assinatura.main(
                [
                    "listar",
                    "--pasta",
                    str(dist),
                    "--modo",
                    "completo",
                    "--saida-lista",
                    str(saida),
                ]
            )
            self.assertEqual(rc, 0)
            linhas = [l for l in saida.read_text(encoding="utf-8").splitlines() if l.strip()]
            self.assertEqual(len(linhas), 6)
            self.assertTrue(any(l.endswith("rustdesk.exe") for l in linhas))
            self.assertFalse(any("usbmmidd_v2" in l for l in linhas))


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
    def test_verifica_com_sucesso_editor_sha256_timestamp_e_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp)
            exe = raiz / "infinity-remote-1.4.9-x86_64-prod.exe"
            exe.write_bytes(b"MZ-signed-payload")
            fake, argv_file = _criar_signtool_falso(raiz, rc=0, saida=SAIDA_SIGNTOOL_OK)

            res = assinatura.verificar_arquivo(
                exe, signtool=str(fake), editor_esperado="Voxcity"
            )
            self.assertEqual(res["editor"], "Voxcity Tecnologia Ltda")
            self.assertEqual(res["algoritmo_hash"], "sha256")
            self.assertIn("2026", str(res["timestamp"]))
            self.assertIn("Timestamp", str(res["timestamper"]))
            self.assertEqual(len(str(res["sha256"])), 64)
            argv = json.loads(argv_file.read_text(encoding="utf-8"))
            self.assertEqual(argv, ["verify", "/pa", "/tw", "/v", str(exe)])

    def test_verifica_sem_timestamp_omite_flag_tw(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp)
            exe = raiz / "app.exe"
            exe.write_bytes(b"MZ")
            sem_ts = "\n".join(
                l for l in SAIDA_SIGNTOOL_OK.splitlines() if "timestamp" not in l.lower()
            )
            fake, argv_file = _criar_signtool_falso(raiz, rc=0, saida=sem_ts)

            res = assinatura.verificar_arquivo(
                exe, signtool=str(fake), exigir_timestamp=False
            )
            self.assertEqual(res["algoritmo_hash"], "sha256")
            argv = json.loads(argv_file.read_text(encoding="utf-8"))
            self.assertEqual(argv, ["verify", "/pa", "/v", str(exe)])

    def test_falha_quando_signtool_retorna_aviso_rc_2_sem_timestamp(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp)
            exe = raiz / "app.exe"
            exe.write_bytes(b"MZ")
            fake, _ = _criar_signtool_falso(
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
            fake, _ = _criar_signtool_falso(raiz, rc=0, saida=SAIDA_SIGNTOOL_OK)
            with self.assertRaises(RuntimeError) as ctx:
                assinatura.verificar_arquivo(
                    exe, signtool=str(fake), editor_esperado="Outra Empresa"
                )
            self.assertIn("editor inesperado", str(ctx.exception))

    def test_falha_quando_algoritmo_hash_nao_e_sha256(self) -> None:
        saida_sha1 = SAIDA_SIGNTOOL_OK.replace(
            "Hash of file (sha256):", "Hash of file (sha1):"
        )
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp)
            exe = raiz / "app.exe"
            exe.write_bytes(b"MZ")
            fake, _ = _criar_signtool_falso(raiz, rc=0, saida=saida_sha1)
            with self.assertRaises(RuntimeError) as ctx:
                assinatura.verificar_arquivo(exe, signtool=str(fake))
            self.assertIn("algoritmo de hash inesperado", str(ctx.exception))
            self.assertIn("sha1", str(ctx.exception))

    def test_falha_quando_saida_nao_tem_timestamp_verificado(self) -> None:
        sem_ts = "\n".join(
            l for l in SAIDA_SIGNTOOL_OK.splitlines() if "timestamp" not in l.lower()
        )
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp)
            exe = raiz / "app.exe"
            exe.write_bytes(b"MZ")
            fake, _ = _criar_signtool_falso(raiz, rc=0, saida=sem_ts)
            with self.assertRaises(RuntimeError) as ctx:
                assinatura.verificar_arquivo(exe, signtool=str(fake))
            self.assertIn("timestamp", str(ctx.exception))

    def test_verificar_varios_recusa_lista_vazia_e_agrega_erros(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp)
            fake, _ = _criar_signtool_falso(raiz, rc=0, saida=SAIDA_SIGNTOOL_OK)
            with self.assertRaises(RuntimeError):
                assinatura.verificar_varios([], signtool=str(fake))

            vazio = raiz / "vazio.exe"
            vazio.write_bytes(b"")
            inexistente = raiz / "faltando.exe"
            with self.assertRaises(RuntimeError) as ctx:
                assinatura.verificar_varios([vazio, inexistente], signtool=str(fake))
            self.assertIn("arquivo vazio", str(ctx.exception))
            self.assertIn("arquivo nao encontrado", str(ctx.exception))

    def test_encontrar_signtool_explicito_e_variavel_ambiente(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp)
            binario = raiz / "signtool.exe"
            binario.write_bytes(b"MZ")
            self.assertEqual(assinatura.encontrar_signtool(str(binario)), str(binario))
            with self.assertRaises(FileNotFoundError):
                assinatura.encontrar_signtool(str(raiz / "nao-existe.exe"))
            with mock.patch.dict(os.environ, {"SIGNTOOL_PATH": str(binario)}, clear=False):
                self.assertEqual(assinatura.encontrar_signtool(), str(binario))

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

    def test_cross_certificate_chain_nao_sobrescreve_editor_nem_timestamper(self) -> None:
        saida_com_cross = (
            SAIDA_SIGNTOOL_OK
            + "\nCross Certificate Chain:\n    Issued to: Microsoft Code Verification Root\n"
        )
        meta = assinatura.extrair_metadados_signtool(saida_com_cross)
        self.assertEqual(meta["editor"], "Voxcity Tecnologia Ltda")
        self.assertEqual(meta["timestamper"], "Certum Timestamp 2026")
        self.assertEqual(meta["algoritmo_hash"], "sha256")

    def test_preparar_pkcs11_usa_barras_normais_e_falha_se_modulo_ausente(self) -> None:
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

            with self.assertRaises(FileNotFoundError):
                assinatura.preparar_pkcs11_cfg(raiz / "ausente.dll", cfg)

    def test_conferir_saida_rejeita_unsigned_extras_ausentes_e_prod_sem_assinatura(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pasta = Path(tmp)
            exe = pasta / "infinity-remote-1.4.9-x86_64-prod.exe"
            msi = pasta / "infinity-remote-1.4.9-x86_64-prod.msi"
            exe.write_bytes(b"MZ")
            msi.write_bytes(b"MSI")
            arqs = assinatura.conferir_saida(pasta, "1.4.9", "prod", assinado=True)
            self.assertEqual(len(arqs), 2)

            with self.assertRaises(ValueError):
                assinatura.conferir_saida(pasta, "1.4.9", "prod", assinado=False)

            extra = pasta / "Package.msi"
            extra.write_bytes(b"EXTRA")
            with self.assertRaises(RuntimeError) as ctx_extra:
                assinatura.conferir_saida(pasta, "1.4.9", "prod", assinado=True)
            self.assertIn("inesperados", str(ctx_extra.exception))
            extra.unlink()

            unsigned = pasta / "infinity-remote-1.4.9-x86_64-prod-unsigned.exe"
            unsigned.write_bytes(b"MZ")
            with self.assertRaises(RuntimeError) as ctx_uns:
                assinatura.conferir_saida(pasta, "1.4.9", "prod", assinado=True)
            self.assertIn("-unsigned", str(ctx_uns.exception))
            unsigned.unlink()

            msi.write_bytes(b"")
            with self.assertRaises(RuntimeError) as ctx_vazio:
                assinatura.conferir_saida(pasta, "1.4.9", "prod", assinado=True)
            self.assertIn("ausente ou vazio", str(ctx_vazio.exception))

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

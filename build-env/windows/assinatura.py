#!/usr/bin/env python3
"""Utilitario de selecao, nomeacao e verificacao de assinatura Windows (Authenticode).

Usado pelo workflow `.github/workflows/infinity-windows-x64.yml`.
Mantem todas as regras independentes do provedor de certificado (eSigner, Cloud HSM,
KeyLocker ou SignPath):
  - seleciona os binarios internos sem tocar em drivers assinados de terceiros
    (`usbmmidd_v2`, `RustDeskPrinterDriver`);
  - gera o nome do instalador removendo `-unsigned` quando assinado e recusando
    build `ambiente=prod` sem assinatura;
  - verifica cada binario com `signtool verify /pa /tw /v`, falhando em exit code != 0
    (inclusive 2 = aviso de timestamp ausente), ausência de timestamp RFC 3161 ou
    editor divergente quando `--editor` e informado.
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Iterable, Sequence

# Drivers WHQL/terceiros ja assinados: nunca reassinar, senao quebra o catalogo.
DIRS_TERCEIROS_ASSINADOS = frozenset({"usbmmidd_v2", "rustdeskprinterdriver"})

# Binarios proprios minimos no diretorio ./rustdesk (6 assinaturas/build contando .exe e .msi).
BINARIOS_CORE_OBRIGATORIOS = ("rustdesk.exe", "librustdesk.dll")
BINARIOS_CORE_OPCIONAIS = ("dylib_virtual_display.dll", "WindowInjection.dll")

EXTENSOES_PE = frozenset({".exe", ".dll"})
AMBIENTES_VALIDOS = frozenset({"homolog", "prod"})
EXTENSOES_ARTEFATO = frozenset({"exe", "msi"})


def _caminho_em_dir_terceiros(relativo: Path) -> bool:
    return any(parte.lower() in DIRS_TERCEIROS_ASSINADOS for parte in relativo.parts[:-1])


def listar_alvos_internos(pasta: Path, modo: str = "minimo") -> list[Path]:
    """Retorna os binarios PE internos a assinar antes do empacotamento .exe/.msi."""
    if modo not in {"minimo", "completo"}:
        raise ValueError(f"modo invalido: {modo!r} (use 'minimo' ou 'completo')")
    if not pasta.is_dir():
        raise FileNotFoundError(f"pasta nao encontrada: {pasta}")

    faltando = [nome for nome in BINARIOS_CORE_OBRIGATORIOS if not (pasta / nome).is_file()]
    if faltando:
        raise FileNotFoundError(
            f"binarios obrigatorios ausentes em {pasta}: {', '.join(faltando)}"
        )

    if modo == "minimo":
        alvos = [pasta / nome for nome in BINARIOS_CORE_OBRIGATORIOS]
        for nome in BINARIOS_CORE_OPCIONAIS:
            cand = pasta / nome
            if cand.is_file():
                alvos.append(cand)
        return sorted(alvos, key=lambda p: p.as_posix().lower())

    alvos_completos: list[Path] = []
    for root, dirs, files in os.walk(pasta):
        # Poda diretorios de drivers de terceiros antes de descer neles.
        dirs[:] = sorted(d for d in dirs if d.lower() not in DIRS_TERCEIROS_ASSINADOS)
        root_path = Path(root)
        for nome in sorted(files):
            arq = root_path / nome
            if arq.suffix.lower() not in EXTENSOES_PE:
                continue
            rel = arq.relative_to(pasta)
            if _caminho_em_dir_terceiros(rel):
                continue
            alvos_completos.append(arq)

    return sorted(alvos_completos, key=lambda p: p.as_posix().lower())


def nome_artefato(versao: str, ambiente: str, ext: str, assinado: bool) -> str:
    """Resolve o nome do instalador e barra prod sem assinatura."""
    versao = versao.strip()
    if not versao:
        raise ValueError("versao vazia")
    if ambiente not in AMBIENTES_VALIDOS:
        raise ValueError(f"ambiente invalido: {ambiente!r} (use homolog ou prod)")
    if ext not in EXTENSOES_ARTEFATO:
        raise ValueError(f"extensao invalida: {ext!r} (use exe ou msi)")
    if ambiente == "prod" and not assinado:
        raise ValueError(
            "build ambiente=prod exige assinatura digital valida; "
            "nao e permitido gerar instalador -unsigned em prod."
        )
    sufixo = "" if assinado else "-unsigned"
    return f"infinity-remote-{versao}-x86_64-{ambiente}{sufixo}.{ext}"


def _versao_windows_kit(caminho: str) -> tuple[int, ...]:
    match = re.search(r"[/\\](\d+(?:\.\d+)+)[/\\]x64[/\\]signtool\.exe$", caminho, re.IGNORECASE)
    if not match:
        return (0,)
    return tuple(int(p) for p in match.group(1).split("."))


def encontrar_signtool(explicito: str | None = None) -> str:
    """Localiza o signtool.exe do Windows SDK (maior versao x64) ou PATH."""
    if explicito:
        if Path(explicito).is_file():
            return explicito
        raise FileNotFoundError(f"signtool nao encontrado em --signtool: {explicito}")

    env_path = os.environ.get("SIGNTOOL_PATH", "").strip()
    if env_path and Path(env_path).is_file():
        return env_path

    for nome in ("signtool.exe", "signtool"):
        achado = shutil.which(nome)
        if achado:
            return achado

    padrao = r"C:\Program Files (x86)\Windows Kits\10\bin\*\x64\signtool.exe"
    candidatos = glob.glob(padrao)
    if candidatos:
        candidatos.sort(key=_versao_windows_kit, reverse=True)
        return candidatos[0]

    raise FileNotFoundError(
        "signtool.exe nao encontrado no PATH nem em Windows Kits 10 x64"
    )


def extrair_metadados_signtool(saida: str) -> dict[str, object]:
    """Extrai algoritmo de hash, editor e confirmacao de timestamp RFC 3161 do `signtool verify /pa /tw /v`."""
    linhas = saida.splitlines()
    em_cert_assinatura = False
    em_cert_timestamp = False
    issued_assinatura: list[str] = []
    issued_timestamp: list[str] = []
    linha_timestamp = ""
    algoritmo_hash = ""

    for linha in linhas:
        limpa = linha.strip()
        baixa = limpa.lower()
        if not algoritmo_hash:
            match_hash = re.match(r"^hash of file \(([^)]+)\):", baixa)
            if match_hash:
                algoritmo_hash = match_hash.group(1).strip()
                continue
        if baixa.startswith("signing certificate chain:"):
            em_cert_assinatura = True
            em_cert_timestamp = False
            continue
        if baixa.startswith("cross certificate chain:"):
            em_cert_assinatura = False
            em_cert_timestamp = False
            continue
        if baixa.startswith("the signature is timestamped:"):
            linha_timestamp = limpa.split(":", 1)[1].strip()
            em_cert_assinatura = False
            continue
        if baixa.startswith("timestamp verified by:"):
            em_cert_assinatura = False
            em_cert_timestamp = True
            continue
        if baixa.startswith("successfully verified:") or baixa.startswith("number of files"):
            em_cert_assinatura = False
            em_cert_timestamp = False
            continue
        if baixa.startswith("issued to:"):
            valor = limpa.split(":", 1)[1].strip()
            if em_cert_assinatura:
                issued_assinatura.append(valor)
            elif em_cert_timestamp:
                issued_timestamp.append(valor)

    return {
        # Na cadeia do signtool /v, o ultimo `Issued to:` da cadeia e o certificado folha (editor).
        "editor": issued_assinatura[-1] if issued_assinatura else "",
        "cadeia_editor": issued_assinatura,
        "algoritmo_hash": algoritmo_hash,
        "timestamp": linha_timestamp,
        "timestamper": issued_timestamp[-1] if issued_timestamp else "",
    }


def _sha256_arquivo(caminho: Path) -> str:
    h = hashlib.sha256()
    with caminho.open("rb") as fh:
        for bloco in iter(lambda: fh.read(65536), b""):
            h.update(bloco)
    return h.hexdigest()


def verificar_arquivo(
    caminho: Path,
    signtool: str,
    editor_esperado: str | None = None,
    exigir_timestamp: bool = True,
    algoritmo_esperado: str = "sha256",
) -> dict[str, object]:
    """Verifica Authenticode (`/pa`) + SHA-256 + timestamp (`/tw`) de um unico arquivo."""
    if not caminho.is_file():
        raise RuntimeError(f"arquivo nao encontrado: {caminho}")
    tamanho = caminho.stat().st_size
    if tamanho <= 0:
        raise RuntimeError(f"arquivo vazio: {caminho}")

    cmd = [signtool, "verify", "/pa"]
    if exigir_timestamp:
        cmd.append("/tw")
    cmd.extend(["/v", str(caminho)])

    proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace", check=False)
    saida = (proc.stdout or "") + "\n" + (proc.stderr or "")
    if proc.returncode != 0:
        raise RuntimeError(
            f"signtool verify falhou (rc={proc.returncode}) em {caminho}:\n{saida.strip()}"
        )

    meta = extrair_metadados_signtool(saida)
    editor = str(meta["editor"])
    algoritmo = str(meta["algoritmo_hash"])
    timestamp = str(meta["timestamp"])
    timestamper = str(meta["timestamper"])

    if not editor:
        raise RuntimeError(
            f"nao foi possivel identificar o editor (Signing Certificate Chain) em {caminho}:\n"
            f"{saida.strip()}"
        )
    if algoritmo_esperado and algoritmo.lower() != algoritmo_esperado.lower():
        raise RuntimeError(
            f"algoritmo de hash inesperado em {caminho}: "
            f"obtido {algoritmo!r}, esperado {algoritmo_esperado!r}"
        )
    if exigir_timestamp and (not timestamp or not timestamper):
        raise RuntimeError(
            f"assinatura sem timestamp RFC 3161 verificado em {caminho} "
            f"(timestamp={timestamp!r}, timestamper={timestamper!r})"
        )
    if editor_esperado and editor_esperado.lower() not in editor.lower():
        raise RuntimeError(
            f"editor inesperado em {caminho}: obtido {editor!r}, esperado conter {editor_esperado!r}"
        )

    return {
        "arquivo": str(caminho),
        "tamanho": tamanho,
        "sha256": _sha256_arquivo(caminho),
        "algoritmo_hash": algoritmo,
        "editor": editor,
        "timestamp": timestamp,
        "timestamper": timestamper,
    }


def verificar_varios(
    arquivos: Iterable[Path],
    signtool: str,
    editor_esperado: str | None = None,
    exigir_timestamp: bool = True,
) -> list[dict[str, object]]:
    lista = list(arquivos)
    if not lista:
        raise RuntimeError("nenhum arquivo informado para verificacao")

    resultados: list[dict[str, object]] = []
    erros: list[str] = []
    for arq in lista:
        try:
            resultados.append(
                verificar_arquivo(
                    arq,
                    signtool=signtool,
                    editor_esperado=editor_esperado,
                    exigir_timestamp=exigir_timestamp,
                )
            )
        except Exception as exc:
            erros.append(str(exc))

    if erros:
        raise RuntimeError("\n---\n".join(erros))
    return resultados


def preparar_pkcs11_cfg(modulo: Path, saida_cfg: Path) -> Path:
    """Grava arquivo de configuracao SunPKCS11 com barras '/' (exigido por Java properties no Windows)."""
    if not modulo.is_file():
        raise FileNotFoundError(f"modulo PKCS#11 nao encontrado: {modulo}")
    caminho_java = modulo.resolve().as_posix()
    saida_cfg.parent.mkdir(parents=True, exist_ok=True)
    saida_cfg.write_text(
        f"name = ssign\nlibrary = {caminho_java}\n",
        encoding="utf-8",
    )
    return saida_cfg


def conferir_saida(pasta: Path, versao: str, ambiente: str, assinado: bool) -> list[Path]:
    """Confere artefatos finais em SignOutput e bloqueia -unsigned ou qualquer arquivo extra."""
    if not pasta.is_dir():
        raise FileNotFoundError(f"pasta de saida nao encontrada: {pasta}")
    if ambiente == "prod" and not assinado:
        raise ValueError("build ambiente=prod exige assinado=true")

    esperados = [
        pasta / nome_artefato(versao, ambiente, "exe", assinado),
        pasta / nome_artefato(versao, ambiente, "msi", assinado),
    ]
    nomes_esperados = {arq.name for arq in esperados}
    for arq in esperados:
        if not arq.is_file() or arq.stat().st_size <= 0:
            raise RuntimeError(f"artefato esperado ausente ou vazio: {arq}")

    entradas = sorted(pasta.iterdir(), key=lambda p: p.name.lower())
    if assinado:
        sobras_unsigned = [
            p.name for p in entradas if "-unsigned" in p.name.lower()
        ]
        if sobras_unsigned:
            raise RuntimeError(
                f"artefato -unsigned proibido em build assinado: {', '.join(sobras_unsigned)}"
            )

    extras = [p.name for p in entradas if p.name not in nomes_esperados or not p.is_file()]
    if extras:
        raise RuntimeError(
            f"arquivos inesperados em {pasta} (esperados apenas {', '.join(sorted(nomes_esperados))}): "
            f"{', '.join(extras)}"
        )

    return esperados


def _parse_bool(valor: str) -> bool:
    baixo = valor.strip().lower()
    if baixo in {"true", "1", "sim", "yes"}:
        return True
    if baixo in {"false", "0", "nao", "no"}:
        return False
    raise argparse.ArgumentTypeError(f"booleano invalido: {valor!r}")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Selecao, nomeacao e verificacao de assinatura Authenticode (Infinity Remote)."
    )
    sub = parser.add_subparsers(dest="comando", required=True)

    p_listar = sub.add_parser("listar", help="Lista binarios PE internos para assinatura.")
    p_listar.add_argument("--pasta", required=True, type=Path)
    p_listar.add_argument("--modo", choices=("minimo", "completo"), default="minimo")
    p_listar.add_argument("--saida-lista", type=Path, default=None)

    p_nome = sub.add_parser("nome-artefato", help="Retorna o nome do instalador (.exe/.msi).")
    p_nome.add_argument("--versao", required=True)
    p_nome.add_argument("--ambiente", required=True, choices=("homolog", "prod"))
    p_nome.add_argument("--ext", required=True, choices=("exe", "msi"))
    p_nome.add_argument("--assinado", required=True, type=_parse_bool)

    p_ver = sub.add_parser("verificar", help="Valida assinatura (/pa /tw) e timestamp RFC 3161.")
    p_ver.add_argument("--arquivos", nargs="*", type=Path, default=[])
    p_ver.add_argument("--pasta", type=Path, default=None)
    p_ver.add_argument("--modo", choices=("minimo", "completo"), default="minimo")
    p_ver.add_argument("--editor", default=None, help="Trecho obrigatorio do campo Issued to.")
    p_ver.add_argument("--signtool", default=None)
    p_ver.add_argument(
        "--sem-timestamp",
        action="store_true",
        help="Uso restrito a testes locais; nunca usar no workflow de release.",
    )

    p_pkcs11 = sub.add_parser("preparar-pkcs11", help="Gera pkcs11.cfg para jsign/SunPKCS11.")
    p_pkcs11.add_argument("--modulo", required=True, type=Path)
    p_pkcs11.add_argument("--saida-cfg", required=True, type=Path)

    p_saida = sub.add_parser("conferir-saida", help="Confere artefatos finais em SignOutput.")
    p_saida.add_argument("--pasta", required=True, type=Path)
    p_saida.add_argument("--versao", required=True)
    p_saida.add_argument("--ambiente", required=True, choices=("homolog", "prod"))
    p_saida.add_argument("--assinado", required=True, type=_parse_bool)

    args = parser.parse_args(argv)

    try:
        if args.comando == "preparar-pkcs11":
            cfg = preparar_pkcs11_cfg(args.modulo, args.saida_cfg)
            print(cfg)
            return 0

        if args.comando == "conferir-saida":
            arqs = conferir_saida(args.pasta, args.versao, args.ambiente, args.assinado)
            for arq in arqs:
                print(f"OK {arq.name} ({arq.stat().st_size} B)")
            return 0

        if args.comando == "listar":
            alvos = listar_alvos_internos(args.pasta, modo=args.modo)
            linhas = [str(p) for p in alvos]
            if args.saida_lista:
                args.saida_lista.parent.mkdir(parents=True, exist_ok=True)
                args.saida_lista.write_text("\n".join(linhas) + "\n", encoding="utf-8")
            for linha in linhas:
                print(linha)
            return 0

        if args.comando == "nome-artefato":
            print(nome_artefato(args.versao, args.ambiente, args.ext, args.assinado))
            return 0

        if args.comando == "verificar":
            alvos: list[Path] = []
            if args.pasta:
                alvos.extend(listar_alvos_internos(args.pasta, modo=args.modo))
            alvos.extend(args.arquivos)
            signtool = encontrar_signtool(args.signtool)
            resultados = verificar_varios(
                alvos,
                signtool=signtool,
                editor_esperado=args.editor,
                exigir_timestamp=not args.sem_timestamp,
            )
            for item in resultados:
                print(
                    f"OK {item['arquivo']} | alg={item['algoritmo_hash']} | sha256={item['sha256']} | "
                    f"editor={item['editor']} | ts={item['timestamp']} ({item['timestamper']})"
                )
            detalhe_ts = "sem timestamp (--sem-timestamp)" if args.sem_timestamp else "+ timestamp RFC 3161"
            print(f"VERIFICADO: {len(resultados)} arquivo(s) com Authenticode /pa SHA-256 {detalhe_ts}.")
            return 0
    except Exception as exc:
        print(f"ERRO: {exc}", file=sys.stderr)
        return 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())

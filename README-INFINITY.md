# Infinity Remote

Fork do [RustDesk](https://github.com/rustdesk/rustdesk) rebrandado para a Vox (épico VoxPlan #34133).

- **Repositório:** https://github.com/Voxcity-Dev/infinity-remote, branch de trabalho `infinity/main`.
- **Origem:** `upstream` = https://github.com/rustdesk/rustdesk, tag `1.4.9` (commit `6c578292e`).
- **Submódulo `libs/hbb_common`:** publicado em
  https://github.com/Voxcity-Dev/infinity-remote-hbb-common, branch `infinity/main`. O
  `.gitmodules` aponta para ele.
- **Licença:** AGPL-3.0, igual ao upstream (`LICENCE` intacto). Quem distribuir o binário
  precisa oferecer o código-fonte correspondente; o campo `Homepage` do `.deb` aponta para
  este repositório.

## Como clonar

```bash
git clone --recurse-submodules -b infinity/main https://github.com/Voxcity-Dev/infinity-remote
# clone já feito sem os submódulos:
git submodule update --init --recursive
```

## O que mudou em relação ao upstream

| Item | Onde |
|---|---|
| Nome `Infinity Remote` (`APP_NAME`) | `libs/hbb_common/src/config.rs` |
| Esquema `infinity-remote://` (espaço do nome vira hífen) | `src/common.rs` (`get_uri_prefix`), `src/core_main.rs` |
| Identificador Linux `infinity-remote` (binário, pacote, serviço systemd, `.desktop`, `/usr/share/infinity-remote`, `/etc/infinity-remote`, `pam.d`) | `src/common.rs` (`get_app_slug`), `flutter/linux/CMakeLists.txt` (`BINARY_NAME`), `build.py` (`linux_slug`), `res/DEBIAN/*`, `src/platform/linux.rs` |
| Título da janela | `flutter/linux/my_application.cc` |
| `.desktop` e unidade systemd do Linux | `res/infinity-remote.desktop`, `res/infinity-remote-link.desktop`, `res/infinity-remote.service` |
| Servidor e chave pública via build (`option_env!`) | `libs/hbb_common/src/config.rs` (`RENDEZVOUS_SERVER`, `RS_PUB_KEY`) |
| URL da API via build (`API_SERVER`; vazio = `http://<RENDEZVOUS_SERVER>:21114`) | `src/common.rs` (`get_api_server_`) |
| Ícone placeholder (∞ `#9ac31c` sobre `#020817`) | `res/infinity/`, `res/*.png`, `res/icon.ico`, `res/scalable.svg`, `flutter/assets/icon.svg` |
| Pacote `.deb`: nome, mantenedor, descrição e `Homepage` | `build.py` (`generate_control_file`) |

O `APPLICATION_ID` Flutter (`com.carriez.flutter_hbb`) continua o do upstream de propósito.
Os arquivos `res/rustdesk*.desktop` e `res/rustdesk.service` também continuam no repo, mas o
`.deb` Flutter não os usa.

## Pacote suportado

Só o **`.deb` Flutter** (Linux x64) é suportado. RPM (`res/rpm*.spec`), AppImage
(`appimage/`), Arch (`res/PKGBUILD`), Flatpak (`flatpak/`) e o `.deb` sciter ainda usam os
nomes `rustdesk` e ficaram fora depois do rename: não foram ajustados nem testados.

## Licença e instalação no Windows

- O fork e o submódulo `libs/hbb_common` (repositório `infinity-remote-hbb-common`) são
  AGPL-3.0, como o RustDesk. O upstream não traz o arquivo de licença no `hbb_common`; o
  fork acrescentou o `LICENCE` (o mesmo texto da raiz deste repositório), que a AGPL pede.
- O instalador Windows (`.exe`, `.msi` e os binários PE internos) é assinado no workflow
  `.github/workflows/infinity-windows-x64.yml` com certificado **Certum Standard OV Cloud
  (SimplySign)**, carimbo de tempo RFC 3161 (`http://time.certum.pl/`) e verificação
  obrigatória `signtool verify /pa /tw /v` exigindo SHA-256 via `build-env/windows/assinatura.py`.
  Os segredos (`CERTUM_EMAIL`, `CERTUM_OTP`) ficam isolados em dois jobs dedicados de
  assinatura (`sign-internals-windows-x64` e `sign-installers-windows-x64`, sem `pip`/`cargo`/
  `nuget`/`msbuild`) atrás do GitHub Environment protegido `windows-signing` (com aprovação
  do dono); artefatos intermediários `staging-*` têm retenção de 1 dia e são removidos ao
  fim do run; `ambiente=prod` exige `assinar=true` e recusa qualquer artefato `-unsigned` ou
  extra. Opcionalmente, a variável `SIGN_EXPECTED_PUBLISHER` no mesmo Environment exige que o
  nome do editor no certificado contenha esse trecho (sem diferenciar maiúsculas).
- Os binários de terceiros baixados no build Windows (motor do Flutter, `usbmmidd_v2` e os
  drivers de impressora) têm o SHA-256 fixado no `env:` do workflow; hash diferente derruba o
  build. Ao trocar a versão de um deles, atualize o hash no mesmo commit.

## Ambientes de build

`build-env/<ambiente>.env` guarda as variáveis lidas em tempo de compilação, um arquivo por
ambiente: `homolog.env` e `prod.env`. É a fonte única: os workflows (`infinity-windows-x64.yml`,
`infinity-linux-x64.yml`) pedem a entrada `ambiente` (homolog | prod) e o `build-linux.sh`
pede o mesmo nome como argumento; as variáveis do repositório (Settings > Variables) não são
mais lidas. O repositório é público: só entra o que já é público.

| Variável | homolog | prod |
|---|---|---|
| `RENDEZVOUS_SERVER` | `186.237.58.169` (hbbs da homolog) | `remote.voxcity.com.br` (o nome, nunca o IP) |
| `RS_PUB_KEY` | chave **pública** do hbbs (não é segredo) | **a preencher**: nasce na 1ª subida do hbbs de prod |
| `API_SERVER` | gateway do homolog + `/core/remote` | `https://api-gateway.voxcity.com.br/core/remote` |

Quem carrega é `build-env/carregar-env.sh` (`. build-env/carregar-env.sh prod`). Ele **recusa**
o build com ambiente fora de homolog | prod, variável vazia (a chave de prod vazia inclusive),
chave que não tem a forma de chave pública do hbbs (base64 de 32 bytes), `API_SERVER` sem
`https://` e, em prod, servidor por IP ou a chave do homolog copiada. Só imprime tamanhos.

Sem as variáveis o binário cairia nos servidores públicos do RustDesk; por isso a recusa.

## Como buildar (Linux, Flutter) — container

O caminho suportado é a imagem `build-env/docker/Dockerfile.linux` (ubuntu:22.04, Rust 1.75,
Flutter 3.24.5 com o patch de `.github/patches`, vcpkg `120deac3062162151622ca4860575a33844ba10b`,
flutter_rust_bridge_codegen 1.80.1) e o script `build-env/docker/build-linux.sh`. Na raiz do repo:

```bash
# imagem (contexto = .github/patches, só para o patch do Flutter)
docker build -t infinity-remote-build:linux -f build-env/docker/Dockerfile.linux .github/patches

# build; o argumento é o nome do ambiente em build-env/ (homolog ou prod, obrigatório)
C=$HOME/.cache/infinity-remote-build
docker run --rm --cpus=3 --memory=12g -u $(id -u):$(id -g) \
  -v "$PWD":/workspace -v "$C":/cache -v "$C/vcpkg-installed":/opt/vcpkg/installed \
  infinity-remote-build:linux bash build-env/docker/build-linux.sh homolog
```

Limites: o container roda com `--cpus=3 --memory=12g`, e o script usa `CARGO_BUILD_JOBS=3` e
`VCPKG_MAX_CONCURRENCY=3` (dá para sobrescrever pelas variáveis de mesmo nome). O cache de
cargo, vcpkg e pub fica em `~/.cache/infinity-remote-build`.

Etapas do script: carrega `build-env/<ambiente>.env` → `vcpkg install` (triplet `x64-linux`,
manifest) → ponte flutter_rust_bridge (só se `src/flutter_ffi.rs` mudou) →
`cargo build --locked --lib --features hwcodec,flutter,unix-file-copy-paste --release` →
`python3 build.py --flutter --skip-cargo`.

A imagem é ubuntu:22.04 (o workflow do upstream usa 18.04), então o `.deb` exige
glibc >= 2.35 (Ubuntu 22.04+ / Debian 12+).

Artefatos, na raiz do repo:

- `flutter/build/linux/x64/release/bundle/infinity-remote` (binário)
- `infinity-remote-<versão>.deb`

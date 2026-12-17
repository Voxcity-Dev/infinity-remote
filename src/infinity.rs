//! Infinity Remote: o que o fork fala com a API do Infinity além do upstream
//! (contrato: infinity-core docs/infinity-remote/contrato-api-cliente.md, "Remote no ticket").
//!
//! - Segredo do computador (`ird_`): pedido com `x-infinity-segredo: novo` no sysinfo,
//!   guardado na config e mandado em sysinfo, heartbeat e auditoria de conexão.
//! - Chave da empresa (`irk_`): colada pelo admin em Configurações (ou no aviso da janela
//!   principal) ou gravada por `--infinity-chave` na instalação em massa. O servidor
//!   (rendezvous, chave pública e API) é sempre o do build: nada disso vem de fora.
//! - Endurecimento: chamada à API do Infinity só com certificado verificado e nunca pelo
//!   desvio TCP do servidor de rendezvous (o upstream faz as duas coisas quando o HTTPS falha:
//!   a primeira com `allow-insecure-tls-fallback`, a segunda por padrão).
//! - Convite (`ric_`): do nome do instalador (Windows) ou do link `infinity-remote://convite/<token>`.
//! - Acesso sem ninguém: o técnico leva a prova (`irp_`) no LoginRequest; o computador com o
//!   consentimento a confere em `/api/autorizar-acesso` (com o segredo). O consentimento é do
//!   id da empresa (`x-infinity-empresa-id`), nunca do nome (#51392).
//! - Com ou sem alguém na frente, o computador repassa a prova na auditoria "autorizada": é
//!   ela que diz ao Infinity quem é o técnico (#51392).
//! - O token `irm_` do técnico fica no cofre do sistema, não em texto na config (#51392).
//!
//! Nenhum valor de chave, segredo, convite, prova ou token vai para log.

#[cfg(not(any(target_os = "android", target_os = "ios")))]
use hbb_common::tokio;
use hbb_common::{
    anyhow::anyhow,
    bail,
    config::{Config, LocalConfig},
    log,
    tls::TlsType,
    ResultType,
};
use serde_json::{json, Map, Value};
use std::time::Duration;

/// Chave de instalação da empresa (`irk_…`). Nunca em log.
pub const OPCAO_CHAVE: &str = "infinity-chave";
/// Troca de empresa pelo caminho elevado (`--infinity-chave` como admin, ou o cartão de
/// Segurança desbloqueado): o serviço grava a chave nova e apaga o segredo, que é pedido de
/// novo. Nunca fica guardada.
pub const OPCAO_TROCA_DE_CHAVE: &str = "infinity-chave-troca";
/// Segredo do computador (`ird_…`). Só o serviço escreve. Nunca em log.
pub const OPCAO_SEGREDO: &str = "infinity-segredo";

/// Convite do ticket (`ric_…`) ainda não entregue ao Infinity.
pub const OPCAO_CONVITE: &str = "infinity-convite";
/// sha256 (hex) do último convite já entregue: o mesmo instalador aberto de novo não o repete.
pub const OPCAO_CONVITE_GASTO: &str = "infinity-convite-gasto";
/// Nome da empresa, quando o Infinity o manda (cabeçalho `x-infinity-empresa`). Só para mostrar.
pub const OPCAO_EMPRESA: &str = "infinity-empresa";
/// O id da empresa (tenant_id, cabeçalho `x-infinity-empresa-id`). Só o serviço grava. É a ele
/// que o "sim" do acesso sem ninguém se amarra: o nome muda e se repete, o id não (#51392).
pub const OPCAO_EMPRESA_ID: &str = "infinity-empresa-id";
/// Último código de erro de pareamento devolvido pelo Infinity (cabeçalho `x-infinity-erro`)
/// ou pelo cliente (`sem-conexao`, `erro-servidor`, `dispositivo-removido`). Só o serviço grava.
pub const OPCAO_ERRO: &str = "infinity-erro";
/// Carimbo enviado pela interface ao clicar "Tentar novamente" ou colar a chave de novo:
/// força o `sync.rs` a reenviar o sysinfo na hora, sem esperar o backoff.
pub const OPCAO_TENTAR_AGORA: &str = "infinity-tentar-agora";
/// Consentimento "técnicos da empresa acessam sem alguém aqui": "Y", "N" ou vazio (não perguntado).
pub const OPCAO_SEM_NINGUEM: &str = "infinity-acesso-sem-ninguem";
/// O nome da empresa que a pessoa viu ao responder o consentimento (só registro; não decide).
pub const OPCAO_SEM_NINGUEM_EMPRESA: &str = "infinity-acesso-sem-ninguem-empresa";
/// O id da empresa da pergunta respondida. A resposta só vale enquanto for o id que o
/// Infinity manda hoje (#51392); o core confere o mesmo id no autorizar-acesso.
pub const OPCAO_SEM_NINGUEM_EMPRESA_ID: &str = "infinity-acesso-sem-ninguem-empresa-id";
/// Lado do técnico: pedido do ticket (`<rustdesk_id>:<pedido_uuid>`) vindo do link de conexão.
pub const OPCAO_LOCAL_PEDIDO: &str = "infinity-pedido";

pub const CABECALHO_SEGREDO: &str = "x-infinity-segredo";
pub const CABECALHO_EMPRESA: &str = "x-infinity-empresa";
pub const CABECALHO_EMPRESA_ID: &str = "x-infinity-empresa-id";
pub const CABECALHO_ERRO: &str = "x-infinity-erro";
const PEDIDO_DE_SEGREDO: &str = "novo";

pub const PREFIXO_SEGREDO: &str = "ird_";
pub const PREFIXO_CHAVE: &str = "irk_";
pub const PREFIXO_CONVITE: &str = "ric_";
pub const PREFIXO_PROVA: &str = "irp_";
const PREFIXO_TOKEN_TECNICO: &str = "irm_";
/// 32 bytes em base64url sem preenchimento.
const TAMANHO_TOKEN: usize = 43;

const TEMPO_LIMITE: Duration = Duration::from_secs(12);
const TEMPO_LIMITE_PROVA: Duration = Duration::from_secs(6);

#[inline]
fn caractere_de_token(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-'
}

/// `prefixo` + 43 caracteres base64url, nada mais.
pub fn token_valido(s: &str, prefixo: &str) -> bool {
    s.len() == prefixo.len() + TAMANHO_TOKEN
        && s.starts_with(prefixo)
        && s[prefixo.len()..].chars().all(caractere_de_token)
}

pub fn sha256_hex(s: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(s.as_bytes());
    h.finalize().iter().map(|b| format!("{:02x}", b)).collect()
}

/// A chave da empresa como o admin a colou (espaços e quebras de linha das pontas fora),
/// se tiver o formato `irk_` + 43 caracteres base64url.
pub fn chave_colada(s: &str) -> Option<String> {
    let s = s.trim();
    if token_valido(s, PREFIXO_CHAVE) {
        Some(s.to_owned())
    } else {
        None
    }
}

/// A chave guardada que vai no sysinfo (valor fora do formato não sai do computador).
pub fn chave() -> Option<String> {
    chave_colada(&Config::get_option(OPCAO_CHAVE))
}

/// O build traz o servidor (RENDEZVOUS_SERVER): rendezvous, relay, chave pública e API não
/// vêm de fora (nome do executável, `--config`, `--option`, `--import-config`, IPC ou
/// registro): as opções `custom-rendezvous-server`, `relay-server`, `key` e `api-server`
/// são ignoradas.
pub fn servidor_so_do_build() -> bool {
    option_env!("RENDEZVOUS_SERVER").map_or(false, |s| !s.trim().is_empty())
}

/// A API do Infinity do build (API_SERVER), se houver: vence qualquer opção `api-server`.
pub fn api_do_build() -> Option<&'static str> {
    option_env!("API_SERVER").filter(|s| !s.trim().is_empty())
}

/// A URL base da API do Infinity (a mesma que o upstream usa para sysinfo e auditoria).
pub fn api_base() -> String {
    crate::common::get_api_server(
        Config::get_option("api-server"),
        Config::get_option("custom-rendezvous-server"),
    )
}

fn prefixo_de_url(base: &str) -> Option<String> {
    let b = sem_porta_padrao(&base.trim().trim_end_matches('/').to_ascii_lowercase());
    if b.is_empty() || crate::common::is_public(&b) {
        None
    } else {
        Some(b)
    }
}

/// A URL vai para a API do Infinity? Confere contra a API do build, a da config deste
/// processo e a que a interface conhece (o processo da interface tem a config sincronizada).
pub fn eh_api_do_infinity(url: &str) -> bool {
    let u = sem_porta_padrao(&url.to_ascii_lowercase());
    let mut bases = vec![api_base()];
    if let Some(s) = option_env!("API_SERVER") {
        bases.push(s.to_owned());
    }
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    bases.push(crate::ui_interface::get_api_server());
    bases
        .iter()
        .filter_map(|b| prefixo_de_url(b))
        .any(|b| e_da_base(&u, &b))
}

/// `https://host:443/...` é o mesmo destino que `https://host/...`: tira o `:443` explícito
/// (só do host, e só em https) para a comparação com a base.
fn sem_porta_padrao(url: &str) -> String {
    const ESQUEMA: &str = "https://";
    let Some(resto) = url.strip_prefix(ESQUEMA) else {
        return url.to_owned();
    };
    let fim = resto.find(|c| c == '/' || c == '?').unwrap_or(resto.len());
    let (autoridade, caminho) = resto.split_at(fim);
    match autoridade.strip_suffix(":443") {
        Some(host) => format!("{}{}{}", ESQUEMA, host, caminho),
        None => url.to_owned(),
    }
}

/// `url` (minúscula) é a própria base ou um caminho/consulta debaixo dela.
fn e_da_base(url: &str, base: &str) -> bool {
    url == base
        || url.strip_prefix(base).map_or(false, |resto| {
            resto.starts_with('/') || resto.starts_with('?')
        })
}

pub struct Resposta {
    pub status: u16,
    pub corpo: String,
    pub cabecalhos: Vec<(String, String)>,
}

impl Resposta {
    pub fn cabecalho(&self, nome: &str) -> Option<&str> {
        self.cabecalhos
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(nome))
            .map(|(_, v)| v.as_str())
    }
}

/// Cliente HTTP só para a API do Infinity: sem proxy nenhum (nem o socks da config nem o
/// HTTP(S)_PROXY do ambiente), sem seguir redirecionamento (o segredo e o token não saltam
/// de host) e só HTTPS, com o certificado sempre verificado. Falhou montar: erro (nunca cai
/// num cliente padrão, como o `create_http_client*` do upstream faz).
macro_rules! cliente_estrito {
    ($builder:expr, $tls:expr) => {{
        let b = $builder
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .https_only(true);
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        let b = match $tls {
            TlsType::NativeTls => b.use_native_tls(),
            _ => b.use_rustls_tls(),
        };
        #[cfg(any(target_os = "android", target_os = "ios"))]
        let b = {
            let _ = $tls;
            match hbb_common::verifier::client_config(false) {
                Ok(c) => b.use_preconfigured_tls(c),
                Err(_) => bail!("TLS da API do Infinity indisponível"),
            }
        };
        b.build()
            .map_err(|_| anyhow!("cliente HTTP da API do Infinity não montou"))?
    }};
}

fn cliente_estrito_async(tls: TlsType) -> ResultType<reqwest::Client> {
    Ok(cliente_estrito!(reqwest::Client::builder(), tls))
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn cliente_estrito_bloqueante(tls: TlsType) -> ResultType<reqwest::blocking::Client> {
    Ok(cliente_estrito!(reqwest::blocking::Client::builder(), tls))
}

/// Chamada à API do Infinity sem os desvios do upstream: só HTTPS, certificado sempre
/// verificado (Rustls e, se o handshake falhar, o TLS nativo do sistema, também verificando),
/// sem proxy, sem redirecionamento e nunca pelo proxy TCP do servidor de rendezvous.
pub async fn requisicao_estrita(
    metodo: &str,
    url: &str,
    corpo: Option<String>,
    cabecalhos: &[(String, String)],
    tempo_limite: Duration,
) -> ResultType<Resposta> {
    if !url.to_ascii_lowercase().starts_with("https://") {
        bail!("A API do Infinity só é chamada por HTTPS");
    }
    let mut ultimo_erro = None;
    for tls in [TlsType::Rustls, TlsType::NativeTls] {
        let cliente = cliente_estrito_async(tls)?;
        let mut req = match metodo.to_ascii_lowercase().as_str() {
            "get" => cliente.get(url),
            "post" => cliente.post(url),
            "put" => cliente.put(url),
            "delete" => cliente.delete(url),
            _ => bail!("Método HTTP não suportado"),
        };
        let mut tem_tipo = false;
        for (k, v) in cabecalhos {
            if k.eq_ignore_ascii_case("content-type") {
                tem_tipo = true;
            }
            req = req.header(k.as_str(), v.as_str());
        }
        if !tem_tipo && corpo.is_some() {
            req = req.header("Content-Type", "application/json");
        }
        if let Some(b) = corpo.clone() {
            req = req.body(b);
        }
        match req.timeout(tempo_limite).send().await {
            Ok(r) => {
                let status = r.status().as_u16();
                let cabecalhos = r
                    .headers()
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_owned()))
                    .collect();
                let corpo = r.text().await?;
                return Ok(Resposta {
                    status,
                    corpo,
                    cabecalhos,
                });
            }
            Err(e) => {
                // Só o tipo do erro: a URL, os cabeçalhos e o corpo não vão para o log.
                let conexao = e.is_connect() || e.is_request();
                log::warn!(
                    "API do Infinity: falha com {:?} (timeout={}, conexão={})",
                    tls,
                    e.is_timeout(),
                    conexao
                );
                ultimo_erro = Some(anyhow!("falha na chamada à API do Infinity"));
                if e.is_timeout() || !conexao {
                    break;
                }
            }
        }
    }
    Err(ultimo_erro.unwrap_or_else(|| anyhow!("falha na chamada à API do Infinity")))
}

/// Cabeçalho "Nome: valor" (formato do `post_request` do upstream) em pares.
fn cabecalho_simples(header: &str) -> Vec<(String, String)> {
    let mut v = Vec::new();
    if let Some((k, val)) = header.split_once(": ") {
        if !k.is_empty() {
            v.push((k.to_owned(), val.to_owned()));
        }
    }
    v
}

/// O `post_request` do upstream, quando o destino é a API do Infinity.
pub async fn post_estrito(url: &str, corpo: String, header: &str) -> ResultType<String> {
    let r = requisicao_estrita(
        "post",
        url,
        Some(corpo),
        &cabecalho_simples(header),
        TEMPO_LIMITE,
    )
    .await?;
    Ok(r.corpo)
}

/// O `http_request_sync` do upstream (cabeçalhos em JSON, resposta em JSON
/// `{status_code, headers, body}`), quando o destino é a API do Infinity.
pub async fn http_estrito(
    url: &str,
    metodo: &str,
    corpo: Option<String>,
    header_json: &str,
) -> ResultType<String> {
    let mut cabecalhos = Vec::new();
    if !header_json.trim().is_empty() {
        // Cabeçalhos que não são um objeto JSON de textos: falha sem mandar nada (o upstream
        // também recusa em parse_json_header_entries); nunca manda sem o Authorization.
        let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(header_json) else {
            bail!("Cabeçalhos da chamada à API do Infinity inválidos");
        };
        for (k, v) in obj {
            let Some(v) = v.as_str() else {
                bail!("Cabeçalhos da chamada à API do Infinity inválidos");
            };
            cabecalhos.push((k, v.to_owned()));
        }
    }
    let r = requisicao_estrita(metodo, url, corpo, &cabecalhos, TEMPO_LIMITE).await?;
    let mut h = Map::new();
    for (k, v) in r.cabecalhos.iter() {
        h.insert(k.to_lowercase(), json!(v));
    }
    let mut res = Map::new();
    res.insert("status_code".into(), json!(r.status));
    res.insert("headers".into(), Value::Object(h));
    res.insert("body".into(), json!(r.corpo));
    Ok(serde_json::to_string(&res)?)
}

// ───────────────────────── lado do computador atendido ─────────────────────────

/// O segredo guardado, se tiver o formato certo.
pub fn segredo() -> Option<String> {
    let s = Config::get_option(OPCAO_SEGREDO);
    if token_valido(&s, PREFIXO_SEGREDO) {
        Some(s)
    } else {
        None
    }
}

/// O cabeçalho do segredo no formato "Nome: valor" do `post_request` (vazio sem segredo).
pub fn cabecalho_segredo() -> String {
    match segredo() {
        Some(s) => format!("{}: {}", CABECALHO_SEGREDO, s),
        None => String::new(),
    }
}

/// O convite pendente, se válido; um valor estragado é apagado.
pub fn convite_pendente() -> Option<String> {
    let c = Config::get_option(OPCAO_CONVITE);
    if c.is_empty() {
        return None;
    }
    if token_valido(&c, PREFIXO_CONVITE) {
        Some(c)
    } else {
        Config::set_option(OPCAO_CONVITE.to_owned(), "".to_owned());
        None
    }
}

/// O convite saiu do Infinity (aceito ou recusado): não volta a ser mandado.
pub fn convite_entregue(convite: &str) {
    Config::set_option(OPCAO_CONVITE_GASTO.to_owned(), sha256_hex(convite));
    if Config::get_option(OPCAO_CONVITE) == convite {
        Config::set_option(OPCAO_CONVITE.to_owned(), "".to_owned());
    }
}

/// Grava um convite novo (do nome do instalador ou do link). Devolve false se o token
/// é inválido ou já foi entregue.
pub fn gravar_convite(convite: &str) -> bool {
    if !token_valido(convite, PREFIXO_CONVITE) {
        return false;
    }
    if Config::get_option(OPCAO_CONVITE_GASTO) == sha256_hex(convite) {
        return false;
    }
    if Config::get_option(OPCAO_CONVITE) != convite {
        Config::set_option(OPCAO_CONVITE.to_owned(), convite.to_owned());
    }
    true
}

/// O mapa de opções que chega pela IPC (`Data::Options`) vem inteiro da interface e pode
/// estar atrasado em relação ao que o serviço acabou de gravar. O segredo só o serviço
/// escreve: fica com o valor dele (a interface não o cria, troca nem apaga).
///
/// A chave da empresa: com o computador numa empresa (há segredo), a interface não a troca
/// pelo mapa (fica a do serviço). Trocar de empresa só por `OPCAO_TROCA_DE_CHAVE`, que vem
/// do caminho elevado: grava a chave nova e apaga o segredo (o próximo sysinfo pede um
/// novo). A troca com a mesma chave de hoje é ignorada (a interface pode reenviar o mapa).
pub fn preservar_opcoes_do_servico(novas: &mut std::collections::HashMap<String, String>) -> bool {
    let manter = |novas: &mut std::collections::HashMap<String, String>, k: &str| {
        let atual = Config::get_option(k);
        if atual.is_empty() {
            novas.remove(k);
        } else {
            novas.insert(k.to_owned(), atual);
        }
    };
    manter(novas, OPCAO_SEGREDO);
    manter(novas, OPCAO_CONVITE_GASTO);
    manter(novas, OPCAO_EMPRESA);
    manter(novas, OPCAO_EMPRESA_ID);
    manter(novas, OPCAO_ERRO);
    let gasto = Config::get_option(OPCAO_CONVITE_GASTO);
    let mut convite_novo = false;
    if let Some(c) = novas.get(OPCAO_CONVITE).cloned() {
        if !c.is_empty() && !gasto.is_empty() && sha256_hex(&c) == gasto {
            novas.remove(OPCAO_CONVITE);
        } else if !c.is_empty()
            && token_valido(&c, PREFIXO_CONVITE)
            && c != Config::get_option(OPCAO_CONVITE)
        {
            convite_novo = true;
        }
    }
    let tentar_atual = Config::get_option(OPCAO_TENTAR_AGORA);
    let tentar_mudou = novas
        .get(OPCAO_TENTAR_AGORA)
        .map_or(false, |v| !v.is_empty() && v != &tentar_atual);
    let troca = novas
        .remove(OPCAO_TROCA_DE_CHAVE)
        .and_then(|c| chave_colada(&c));
    let chave_atual = Config::get_option(OPCAO_CHAVE);
    let ja_tinha_vinculo =
        segredo().is_some() || !Config::get_option(OPCAO_EMPRESA_ID).is_empty();
    let mut limpar_erro_agora = convite_novo || tentar_mudou;
    let mut trocou_empresa = false;
    match troca {
        Some(nova) if nova != chave_atual.trim() || segredo().is_none() => {
            let mudou_chave = nova != chave_atual.trim();
            novas.insert(OPCAO_CHAVE.to_owned(), nova);
            novas.remove(OPCAO_SEGREDO);
            // O nome e o consentimento eram da empresa antiga: na nova, pergunta de novo.
            novas.remove(OPCAO_EMPRESA);
            novas.remove(OPCAO_EMPRESA_ID);
            novas.remove(OPCAO_SEM_NINGUEM);
            novas.remove(OPCAO_SEM_NINGUEM_EMPRESA);
            novas.remove(OPCAO_SEM_NINGUEM_EMPRESA_ID);
            limpar_erro_agora = true;
            trocou_empresa = troca_de_chave_exige_desconexao(mudou_chave, ja_tinha_vinculo);
            log::info!("Infinity: chave da empresa trocada; o segredo será pedido de novo");
        }
        _ => {
            if segredo().is_some() {
                manter(novas, OPCAO_CHAVE);
            } else if let Some(nova) = novas.get(OPCAO_CHAVE).and_then(|s| chave_colada(s)) {
                if Some(nova.as_str()) != chave_colada(&chave_atual).as_deref() {
                    limpar_erro_agora = true;
                }
            }
        }
    }
    if limpar_erro_agora {
        novas.remove(OPCAO_ERRO);
    }
    trocou_empresa
}

/// Envia o convite do nome do instalador ao serviço já instalado pela IPC, sem tocar na
/// config local do usuário com o segredo do serviço.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[tokio::main(flavor = "current_thread")]
pub async fn enviar_convite_ao_servico(convite: &str) -> ResultType<()> {
    use crate::ipc::{connect, Data};
    if !token_valido(convite, PREFIXO_CONVITE) {
        bail!("Convite fora do formato");
    }
    let mut c = connect(1000, "").await?;
    c.send(&Data::Options(None)).await?;
    let Some(Data::Options(Some(mut opcoes))) = c.next_timeout(1000).await? else {
        bail!("O serviço não respondeu");
    };
    if opcoes.get(OPCAO_CONVITE_GASTO).map(|s| s.as_str()) == Some(sha256_hex(convite).as_str()) {
        return Ok(());
    }
    opcoes.insert(OPCAO_CONVITE.to_owned(), convite.to_owned());
    let mut c = connect(1000, "").await?;
    c.send(&Data::Options(Some(opcoes))).await?;
    c.next_timeout(1000).await.ok();
    Ok(())
}

/// Backoff progressivo quando há chave pendente de confirmação (5 s → 15 s → 30 s → 120 s).
pub const ESPERA_SYSINFO_CHAVE_SEGS: [u64; 4] = [5, 15, 30, 120];

/// Espera (em segundos) após `tentativas_falhas` falhas consecutivas de pareamento:
/// 1 falha → 5 s, 2 → 15 s, 3 → 30 s, 4+ → 120 s.
pub fn espera_sysinfo_chave_segs(tentativas_falhas: usize) -> u64 {
    ESPERA_SYSINFO_CHAVE_SEGS[tentativas_falhas
        .saturating_sub(1)
        .min(ESPERA_SYSINFO_CHAVE_SEGS.len() - 1)]
}

/// Classifica o erro retornado pelo `/api/sysinfo` (quando não respondeu `SYSINFO_UPDATED`)
/// e indica se deve ser gravado em `OPCAO_ERRO` para exibição na interface.
pub fn classificar_erro_sysinfo(
    status: u16,
    erro_cabecalho: Option<&str>,
    com_chave: bool,
    com_convite: bool,
    tinha_segredo: bool,
) -> (Option<String>, bool) {
    if status >= 500 {
        return (
            Some("erro-servidor".to_owned()),
            (com_chave || com_convite) && !tinha_segredo,
        );
    }
    let erro_cab = erro_cabecalho
        .map(erro_sanitizado)
        .filter(|s| !s.is_empty());
    let erro = erro_cab.clone().or_else(|| {
        if status >= 400 {
            Some("erro-servidor".to_owned())
        } else if com_chave || com_convite {
            Some("sem-empresa".to_owned())
        } else {
            None
        }
    });
    let deve_registrar = erro.is_some()
        && (com_chave || com_convite || (tinha_segredo && erro_cab.is_some()));
    (erro, deve_registrar)
}

/// Sanitiza o código de erro vindo do cabeçalho `x-infinity-erro` (texto hostil: só ASCII
/// `[a-z0-9-]`, até 40 caracteres).
pub fn erro_sanitizado(cru: &str) -> String {
    cru.trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '-')
        .take(40)
        .collect()
}

pub fn registrar_erro(codigo: &str) {
    let limpo = erro_sanitizado(codigo);
    if Config::get_option(OPCAO_ERRO) != limpo {
        Config::set_option(OPCAO_ERRO.to_owned(), limpo);
    }
}

pub fn limpar_erro() {
    if !Config::get_option(OPCAO_ERRO).is_empty() {
        Config::set_option(OPCAO_ERRO.to_owned(), "".to_owned());
    }
}

/// O computador foi removido no Infinity (`heartbeat` devolveu `infinity_desvinculado: true`):
/// limpa segredo, chave, empresa e consentimento para não voltar sozinho nem ficar preso em
/// "Ligado a <empresa>", e registra o aviso para quem usa o programa.
pub fn limpar_vinculo_removido() {
    for k in [
        OPCAO_SEGREDO,
        OPCAO_CHAVE,
        OPCAO_EMPRESA,
        OPCAO_EMPRESA_ID,
        OPCAO_SEM_NINGUEM,
        OPCAO_SEM_NINGUEM_EMPRESA,
        OPCAO_SEM_NINGUEM_EMPRESA_ID,
    ] {
        if !Config::get_option(k).is_empty() {
            Config::set_option(k.to_owned(), "".to_owned());
        }
    }
    registrar_erro("dispositivo-removido");
}

/// Caminho elevado (`--infinity-chave`): pede ao serviço, só pela IPC, a troca da chave da
/// empresa. Diferente de `ipc::set_option`/`get_options`, não grava a config local deste
/// processo (que guardaria o pedido de troca e o segredo ird_ no arquivo do admin).
#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[tokio::main(flavor = "current_thread")]
pub async fn pedir_troca_de_chave(chave: &str) -> ResultType<()> {
    use crate::ipc::{connect, Data};
    // Lê as opções do serviço direto pela IPC: `ipc::get_options_async` as gravaria na
    // config deste processo (o admin), com o segredo ird_ junto.
    let mut c = connect(1000, "").await?;
    c.send(&Data::Options(None)).await?;
    let Some(Data::Options(Some(mut opcoes))) = c.next_timeout(1000).await? else {
        bail!("O serviço não respondeu");
    };
    opcoes.insert(OPCAO_TROCA_DE_CHAVE.to_owned(), chave.to_owned());
    let agora = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis().to_string())
        .unwrap_or_else(|_| "1".to_owned());
    opcoes.insert(OPCAO_TENTAR_AGORA.to_owned(), agora);
    let mut c = connect(1000, "").await?;
    c.send(&Data::Options(Some(opcoes))).await?;
    c.next_timeout(1000).await.ok();
    Ok(())
}

pub(crate) fn troca_de_chave_exige_desconexao(mudou_chave: bool, ja_tinha_vinculo: bool) -> bool {
    mudou_chave || ja_tinha_vinculo
}

pub(crate) fn sysinfo_trocou_empresa(
    aceito: bool,
    com_convite: bool,
    tinha_segredo: bool,
    empresa_id_anterior: &str,
    id_novo: Option<&str>,
) -> bool {
    match id_novo {
        Some(novo) if !empresa_id_anterior.is_empty() => empresa_id_anterior != novo,
        Some(_) => aceito && com_convite && tinha_segredo,
        None => aceito && com_convite && (tinha_segredo || !empresa_id_anterior.is_empty()),
    }
}

pub struct RespostaSysinfo {
    pub texto: String,
    pub erro: Option<String>,
    pub trocou_empresa: bool,
}

/// POST /api/sysinfo com o segredo (ou o pedido de um novo). Guarda o segredo que vier no
/// cabeçalho da resposta, só se ainda não havia um.
///
/// `com_convite`: o corpo levou um convite. Aceito, o computador pode ter mudado de empresa:
/// sem o nome novo no cabeçalho, o nome e o consentimento de antes saem (o "sim" dado a uma
/// empresa não fica valendo para a do convite).
/// `com_chave`: o corpo levou uma chave de instalação `irk_` (permite gravar diagnóstico de
/// falha para a interface sem poluir um computador recém-instalado ainda sem chave).
pub async fn post_sysinfo(
    url: &str,
    corpo: String,
    com_convite: bool,
    com_chave: bool,
) -> ResultType<RespostaSysinfo> {
    let tinha = segredo();
    let valor = tinha
        .clone()
        .unwrap_or_else(|| PEDIDO_DE_SEGREDO.to_owned());
    let r = match requisicao_estrita(
        "post",
        url,
        Some(corpo),
        &[(CABECALHO_SEGREDO.to_owned(), valor)],
        TEMPO_LIMITE,
    )
    .await
    {
        Ok(r) => r,
        Err(e) => {
            if (com_chave || com_convite) && tinha.is_none() {
                registrar_erro("sem-conexao");
            }
            return Err(e);
        }
    };
    let texto = r.corpo.trim().to_owned();
    if r.status >= 500 {
        let (erro, deve_registrar) =
            classificar_erro_sysinfo(r.status, None, com_chave, com_convite, tinha.is_some());
        if deve_registrar {
            if let Some(ref cod) = erro {
                registrar_erro(cod);
            }
        }
        return Ok(RespostaSysinfo {
            texto,
            erro,
            trocou_empresa: false,
        });
    }
    let empresa_id_anterior = Config::get_option(OPCAO_EMPRESA_ID);
    if tinha.is_none() {
        if let Some(s) = r.cabecalho(CABECALHO_SEGREDO) {
            let s = s.trim();
            if token_valido(s, PREFIXO_SEGREDO) {
                Config::set_option(OPCAO_SEGREDO.to_owned(), s.to_owned());
                log::info!("Infinity: segredo do computador recebido e guardado");
            } else {
                log::warn!("Infinity: cabeçalho de segredo fora do formato, ignorado");
            }
        }
    }
    let aceito = texto == "SYSINFO_UPDATED";
    let id = r.cabecalho(CABECALHO_EMPRESA_ID).and_then(id_de_empresa);
    let trocou_empresa = sysinfo_trocou_empresa(
        aceito,
        com_convite,
        tinha.is_some(),
        &empresa_id_anterior,
        id.as_deref(),
    );
    match id {
        Some(id) => {
            if Config::get_option(OPCAO_EMPRESA_ID) != id {
                // Outra empresa: o id novo entra antes de tudo. O "sim" guardado é de outro
                // id e deixa de valer nesta mesma gravação (sem janela); depois sai.
                Config::set_option(OPCAO_EMPRESA_ID.to_owned(), id);
                esquecer_consentimento();
            }
        }
        None if aceito && (com_convite || !Config::get_option(OPCAO_EMPRESA_ID).is_empty()) => {
            // Aceito sem o id (convite, ou servidor sem suporte ao cabeçalho): não se sabe a empresa.
            esquecer_empresa();
            log::warn!(
                "Infinity: sysinfo aceito sem o id da empresa; acesso sem ninguém desligado"
            );
        }
        None => {}
    }
    let nome = r
        .cabecalho(CABECALHO_EMPRESA)
        .map(nome_de_empresa)
        .unwrap_or_default();
    if !nome.is_empty() {
        if Config::get_option(OPCAO_EMPRESA) != nome {
            Config::set_option(OPCAO_EMPRESA.to_owned(), nome);
        }
    } else if com_convite && aceito {
        esquecer_empresa();
        log::warn!("Infinity: convite aceito sem o nome da empresa; acesso sem ninguém desligado");
    }
    if texto == "SYSINFO_UPDATED" {
        limpar_erro();
        return Ok(RespostaSysinfo {
            texto,
            erro: None,
            trocou_empresa,
        });
    }
    let (erro, deve_registrar) = classificar_erro_sysinfo(
        r.status,
        r.cabecalho(CABECALHO_ERRO),
        com_chave,
        com_convite,
        tinha.is_some(),
    );
    if deve_registrar {
        if let Some(ref cod) = erro {
            registrar_erro(cod);
        }
    }
    Ok(RespostaSysinfo {
        texto,
        erro,
        trocou_empresa,
    })
}
/// O nome, o id e o consentimento da empresa de antes saem (o consentimento volta a ser
/// perguntado quando o nome e o id chegarem). O id sai primeiro: sem id, nada vale.
fn esquecer_empresa() {
    for k in [OPCAO_EMPRESA_ID, OPCAO_EMPRESA] {
        if !Config::get_option(k).is_empty() {
            Config::set_option(k.to_owned(), "".to_owned());
        }
    }
    esquecer_consentimento();
}

fn esquecer_consentimento() {
    for k in [
        OPCAO_SEM_NINGUEM,
        OPCAO_SEM_NINGUEM_EMPRESA_ID,
        OPCAO_SEM_NINGUEM_EMPRESA,
    ] {
        if !Config::get_option(k).is_empty() {
            Config::set_option(k.to_owned(), "".to_owned());
        }
    }
}

/// O id da empresa no cabeçalho: só um uuid, em minúsculas.
fn id_de_empresa(cru: &str) -> Option<String> {
    let id = cru.trim().to_ascii_lowercase();
    if uuid_valido(&id) && id.matches('-').count() == 4 {
        Some(id)
    } else {
        None
    }
}

/// Caracteres invisíveis que mudam a direção ou escondem texto (U+202E e companhia): na
/// pergunta do consentimento, disfarçariam um nome como outro.
fn invisivel(c: char) -> bool {
    matches!(c,
        '\u{00AD}' | '\u{061C}' | '\u{180E}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}'
        | '\u{2060}'..='\u{2069}' | '\u{FEFF}' | '\u{FFF9}'..='\u{FFFB}')
}

/// O nome da empresa vem codificado em URL (cabeçalho HTTP é ASCII). Texto hostil: sem
/// controle nem invisíveis, até 80 caracteres.
fn nome_de_empresa(cru: &str) -> String {
    let decodificado = percent_decode(cru.trim());
    decodificado
        .chars()
        .filter(|c| !c.is_control() && !invisivel(*c))
        .take(80)
        .collect::<String>()
        .trim()
        .to_owned()
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            // Pelos bytes: fatiar o &str no meio de um caractere multibyte entra em pânico.
            let hex = std::str::from_utf8(&b[i + 1..i + 3]).ok();
            if let Some(v) = hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// O nome da empresa que o Infinity mandou (validado no core), ou vazio.
pub fn empresa() -> String {
    Config::get_option(OPCAO_EMPRESA).trim().to_owned()
}

/// O id da empresa que o Infinity mandou (validado no core), ou vazio.
pub fn empresa_id() -> String {
    Config::get_option(OPCAO_EMPRESA_ID).trim().to_owned()
}

/// O consentimento "técnicos da empresa acessam sem alguém aqui" foi dado para a empresa (pelo
/// id) a que o computador está ligado hoje.
pub fn consentimento_dado() -> bool {
    consentimento_vale(
        &Config::get_option(OPCAO_SEM_NINGUEM),
        &Config::get_option(OPCAO_SEM_NINGUEM_EMPRESA_ID),
        &empresa_id(),
    )
}

fn consentimento_vale(resposta: &str, id_da_resposta: &str, id_hoje: &str) -> bool {
    resposta == "Y" && !id_hoje.is_empty() && id_da_resposta.trim() == id_hoje
}

/// Por que o acesso sem ninguém não abriu. `pelo_infinity`: o Infinity respondeu e recusou
/// (ou a prova veio fora do formato); falso = não deu para perguntar (rede, sem API).
pub struct Recusa {
    pub mensagem: String,
    pub pelo_infinity: bool,
}

/// Chegou conexão com prova e o consentimento está dado: o Infinity aprova?
/// Ok(nome do técnico) ou Err(a recusa).
pub async fn autorizar_acesso(peer_id: &str, prova: &str) -> Result<String, Recusa> {
    if !token_valido(prova, PREFIXO_PROVA) {
        return Err(Recusa {
            mensagem: "A prova de acesso do Infinity é inválida.".to_owned(),
            pelo_infinity: true,
        });
    }
    let base = api_base();
    if base.is_empty() {
        return Err(Recusa {
            mensagem: "Este computador não está ligado ao Infinity.".to_owned(),
            pelo_infinity: false,
        });
    }
    // O id da empresa a que a pessoa deu o "sim": o core recusa se não for a deste computador.
    let corpo = json!({
        "id": Config::get_id(),
        "uuid": crate::encode64(hbb_common::get_uuid()),
        "prova": prova,
        "peer_id": peer_id,
        "consentimento": Config::get_option(OPCAO_SEM_NINGUEM_EMPRESA_ID).trim(),
    })
    .to_string();
    let mut cabecalhos = Vec::new();
    if let Some(s) = segredo() {
        cabecalhos.push((CABECALHO_SEGREDO.to_owned(), s));
    }
    let r = match requisicao_estrita(
        "post",
        &format!("{}/api/autorizar-acesso", base),
        Some(corpo),
        &cabecalhos,
        TEMPO_LIMITE,
    )
    .await
    {
        Ok(r) => r,
        Err(_) => {
            return Err(Recusa {
                mensagem: "Não foi possível falar com o Infinity para autorizar o acesso."
                    .to_owned(),
                pelo_infinity: false,
            })
        }
    };
    let v: Value = serde_json::from_str(&r.corpo).unwrap_or(Value::Null);
    if r.status == 200 && v["permitido"].as_bool() == Some(true) {
        return Ok(v["tecnico"]["nome"].as_str().unwrap_or_default().to_owned());
    }
    let motivo = v["motivo"].as_str().unwrap_or_default().to_owned();
    log::warn!(
        "Infinity: acesso sem ninguém recusado (status {}, motivo {:?})",
        r.status,
        motivo
    );
    let mensagem = v["mensagem"]
        .as_str()
        .map(|s| {
            s.chars()
                .filter(|c| !c.is_control())
                .take(200)
                .collect::<String>()
        })
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            "O Infinity não autorizou o acesso sem alguém no computador.".to_owned()
        });
    // 200 com permitido:false é recusa; outro status (5xx, gateway) é falha de quem responde.
    Err(Recusa {
        mensagem,
        pelo_infinity: r.status == 200,
    })
}

// ───────────────────────── técnico: o token no cofre (#51392) ─────────────────────────
//
// O token irm_ do técnico abre todos os computadores da empresa que consentiram. Em vez de
// texto puro na config local (`access_token`), ele vai para o cofre do sistema (Credential
// Manager, Keychain, Secret Service) e a config guarda só a marca `MARCA_DO_COFRE`. Sem cofre
// (Linux sem Secret Service, celular), fica na config como antes, com aviso no log. O token
// que um programa anterior deixou em texto vai para o cofre na 1ª leitura.

/// Sinal local (interface) de que o cofre do sistema falhou ao guardar o token do técnico.
pub const OPCAO_LOCAL_COFRE_INDISPONIVEL: &str = "infinity-cofre-indisponivel";

/// O que fica no lugar do token na config local quando ele está no cofre.
pub const MARCA_DO_COFRE: &str = "infinity-cofre";
const CHAVE_DO_TOKEN: &str = "access_token";
#[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
const SERVICO_NO_COFRE: &str = "Infinity Remote";

#[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
mod cofre {
    use super::*;

    fn entrada() -> Option<keyring::Entry> {
        keyring::Entry::new(SERVICO_NO_COFRE, CHAVE_DO_TOKEN)
            .map_err(|e| log::warn!("Infinity: cofre do sistema indisponível: {}", e))
            .ok()
    }

    pub fn guardar(token: &str) -> bool {
        match entrada().map(|e| e.set_password(token)) {
            Some(Ok(())) => true,
            Some(Err(e)) => {
                log::warn!("Infinity: o token não coube no cofre do sistema: {}", e);
                false
            }
            None => false,
        }
    }

    pub fn ler() -> Option<String> {
        match entrada()?.get_password() {
            Ok(t) => Some(t),
            Err(keyring::Error::NoEntry) => None,
            Err(e) => {
                log::warn!("Infinity: token não lido do cofre do sistema: {}", e);
                None
            }
        }
    }

    pub fn apagar() {
        if let Some(e) = entrada() {
            match e.delete_credential() {
                Ok(()) | Err(keyring::Error::NoEntry) => {}
                Err(e) => log::warn!("Infinity: token não apagado do cofre do sistema: {}", e),
            }
        }
    }
}

#[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
mod cofre {
    pub fn guardar(_token: &str) -> bool {
        false
    }
    pub fn ler() -> Option<String> {
        None
    }
    pub fn apagar() {}
}

/// `access_token` na config local é a chave que o upstream lê e grava (Flutter, Sciter,
/// Rust): toda leitura e gravação dela passa por aqui.
pub fn eh_a_chave_do_token(chave: &str) -> bool {
    chave == CHAVE_DO_TOKEN
}

lazy_static::lazy_static! {
    /// O token lido do cofre, nesta execução: a interface o pede a cada chamada da API e o
    /// cofre (D-Bus, Keychain) não precisa ser consultado toda vez.
    static ref TOKEN_DO_COFRE: std::sync::Mutex<Option<String>> = Default::default();
}

/// Evita tentar o cofre repetidamente em cada leitura após falha nesta execução.
static COFRE_FALHOU_NO_PROCESSO: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

fn lembrar_do_cofre(token: Option<String>) {
    if let Ok(mut t) = TOKEN_DO_COFRE.lock() {
        *t = token;
    }
}

/// Resultado da tentativa de guardar o token `irm_` no cofre: valor que vai em `access_token`
/// na config local e se o aviso de cofre indisponível deve ficar ligado para a interface.
pub(crate) fn destino_do_token(token: &str, guardou_no_cofre: bool) -> (String, bool) {
    if guardou_no_cofre {
        (MARCA_DO_COFRE.to_owned(), false)
    } else {
        (token.to_owned(), true)
    }
}

fn sinalizar_cofre_indisponivel(indisponivel: bool) {
    LocalConfig::set_option(
        OPCAO_LOCAL_COFRE_INDISPONIVEL.to_owned(),
        if indisponivel { "Y" } else { "" }.to_owned(),
    );
}

/// Grava o token do técnico: o irm_ no cofre (a config fica com a marca); vazio apaga dos
/// dois; outro valor (que não é do Infinity) fica na config como no upstream.
pub fn guardar_token(token: &str) {
    if token.is_empty() || !token.starts_with(PREFIXO_TOKEN_TECNICO) {
        lembrar_do_cofre(None);
        cofre::apagar();
        COFRE_FALHOU_NO_PROCESSO.store(false, std::sync::atomic::Ordering::Relaxed);
        sinalizar_cofre_indisponivel(false);
        LocalConfig::set_option(CHAVE_DO_TOKEN.to_owned(), token.to_owned());
        return;
    }
    let guardou = cofre::guardar(token);
    let (na_config, cofre_indisponivel) = destino_do_token(token, guardou);
    COFRE_FALHOU_NO_PROCESSO.store(cofre_indisponivel, std::sync::atomic::Ordering::Relaxed);
    if guardou {
        lembrar_do_cofre(Some(token.to_owned()));
    } else {
        lembrar_do_cofre(None);
        log::warn!("Infinity: sem cofre do sistema; o token fica na config local");
    }
    sinalizar_cofre_indisponivel(cofre_indisponivel);
    LocalConfig::set_option(CHAVE_DO_TOKEN.to_owned(), na_config);
}

/// O token do técnico, do cofre ou da config (vazio se não há).
pub fn token_guardado() -> String {
    let na_config = LocalConfig::get_option(CHAVE_DO_TOKEN);
    match token_na_config(&na_config) {
        OndeEsta::NoCofre => {
            if let Some(t) = TOKEN_DO_COFRE.lock().ok().and_then(|t| t.clone()) {
                return t;
            }
            let lido = cofre::ler();
            lembrar_do_cofre(lido.clone());
            lido.unwrap_or_default()
        }
        OndeEsta::EmTexto => {
            // Deixado em texto por um programa anterior (ou sem cofre): tenta levar ao cofre
            // uma vez por execução (sem martelar D-Bus/Keychain a cada leitura se já falhou).
            if !COFRE_FALHOU_NO_PROCESSO.load(std::sync::atomic::Ordering::Relaxed) {
                if cofre::guardar(&na_config) {
                    lembrar_do_cofre(Some(na_config.clone()));
                    sinalizar_cofre_indisponivel(false);
                    LocalConfig::set_option(CHAVE_DO_TOKEN.to_owned(), MARCA_DO_COFRE.to_owned());
                } else {
                    COFRE_FALHOU_NO_PROCESSO.store(true, std::sync::atomic::Ordering::Relaxed);
                    sinalizar_cofre_indisponivel(true);
                }
            }
            na_config
        }
        OndeEsta::Outro => na_config,
    }
}

#[derive(Debug, PartialEq)]
enum OndeEsta {
    NoCofre,
    EmTexto,
    Outro,
}

fn token_na_config(valor: &str) -> OndeEsta {
    if valor == MARCA_DO_COFRE {
        OndeEsta::NoCofre
    } else if valor.starts_with(PREFIXO_TOKEN_TECNICO) {
        OndeEsta::EmTexto
    } else {
        OndeEsta::Outro
    }
}

/// O cache da agenda e dos grupos (`*_ab`, `*_group`) guardava o token para conferir se o
/// cache é do login de hoje: guarda agora só a impressão dele (sha256).
pub fn token_para_o_cache(token: &str) -> String {
    if token.starts_with(PREFIXO_TOKEN_TECNICO) {
        format!("sha256:{}", sha256_hex(token))
    } else {
        token.to_owned()
    }
}

/// O JSON do cache que a interface manda gravar, com o token trocado pela impressão.
pub fn cache_sem_token(json: String) -> String {
    let Ok(mut v) = serde_json::from_str::<Value>(&json) else {
        return json;
    };
    let Some(t) = v
        .get("access_token")
        .and_then(|t| t.as_str())
        .map(str::to_owned)
    else {
        return json;
    };
    if !t.starts_with(PREFIXO_TOKEN_TECNICO) {
        return json;
    }
    v["access_token"] = json!(token_para_o_cache(&t));
    v.to_string()
}

/// O cache é do token de hoje? Aceita a impressão (programa novo) e o token cru (cache antigo).
pub fn cache_do_token(no_cache: &str, token: &str) -> bool {
    !token.is_empty() && (no_cache == token || no_cache == token_para_o_cache(token))
}

// ───────────────────────────── lado do técnico ─────────────────────────────

pub fn id_do_computador_valido(id: &str) -> bool {
    (6..=12).contains(&id.len()) && id.chars().all(|c| c.is_ascii_digit())
}

fn uuid_valido(s: &str) -> bool {
    s.len() == 36 && s.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
}

fn pedido_para(rustdesk_id: &str) -> Option<String> {
    let v = LocalConfig::get_option(OPCAO_LOCAL_PEDIDO);
    let (id, pedido) = v.split_once(':')?;
    if id != rustdesk_id {
        return None;
    }
    LocalConfig::set_option(OPCAO_LOCAL_PEDIDO.to_owned(), "".to_owned());
    if uuid_valido(pedido) {
        Some(pedido.to_owned())
    } else {
        None
    }
}

/// No computador atendido: a prova que vale para este login. O programa do técnico só a manda no
/// 1º login da conexão; com a senha digitada, o 2º vem sem ela, e a auditoria "autorizada"
/// sairia sem técnico. Por isso a prova fica guardada por conexão e volta nos logins seguintes
/// do mesmo `my_id`. De outro id, é esquecida. Serve só para a auditoria: o acesso sem ninguém
/// olha a prova que veio no próprio login.
pub fn prova_da_conexao(
    guardada: &mut Option<(String, String)>,
    my_id: &str,
    prova_do_login: &str,
) -> String {
    if token_valido(prova_do_login, PREFIXO_PROVA) {
        *guardada = Some((my_id.to_owned(), prova_do_login.to_owned()));
    } else if guardada.as_ref().map_or(false, |(id, _)| id != my_id) {
        *guardada = None;
    }
    guardada
        .as_ref()
        .map(|(_, prova)| prova.clone())
        .unwrap_or_default()
}

/// Antes de conectar: o técnico logado no Infinity pede a prova de acesso (vale 2 min, uso
/// único) para este computador. Sem login, computador de outra empresa ou API fora do ar:
/// None, e a conexão segue o fluxo normal (senha ou o Permitir de quem está no PC).
pub async fn pedir_prova(rustdesk_id: &str) -> Option<String> {
    if !id_do_computador_valido(rustdesk_id) {
        return None;
    }
    let token = token_guardado();
    if !token.starts_with(PREFIXO_TOKEN_TECNICO) {
        return None;
    }
    let base = api_base();
    if base.is_empty() {
        return None;
    }
    let mut corpo = json!({ "rustdesk_id": rustdesk_id });
    if let Some(p) = pedido_para(rustdesk_id) {
        corpo["pedido_id"] = json!(p);
    }
    let r = requisicao_estrita(
        "post",
        &format!("{}/api/acessos/prova", base),
        Some(corpo.to_string()),
        &[("Authorization".to_owned(), format!("Bearer {}", token))],
        TEMPO_LIMITE_PROVA,
    )
    .await
    .ok()?;
    if r.status != 200 {
        log::info!(
            "Infinity: sem prova de acesso para esta conexão (status {})",
            r.status
        );
        return None;
    }
    let v: Value = serde_json::from_str(&r.corpo).ok()?;
    let prova = v["prova"].as_str()?.to_owned();
    if token_valido(&prova, PREFIXO_PROVA) {
        log::info!("Infinity: prova de acesso obtida para a conexão");
        Some(prova)
    } else {
        None
    }
}

// ───────────────────── técnico: gravação da sessão (#34141) ─────────────────────
//
// Com a empresa gravando (`GET /api/gravacao/config` → `modo`), o programa do técnico grava
// numa pasta só da conexão. `modo` (#51387): `sempre` grava a sessão inteira, sem o ⏺;
// `tecnico` mostra o ⏺ e o técnico liga e para; `desligado` não grava. Core antigo sem `modo`:
// vale o `gravar` (true = sempre). A gravação fica em `<vídeos>/Infinity/<id>-<início>`, em MP4
// (VP9 pelo `scrap::mp4`, H264/H265 pelo ffmpeg). Ao fim da sessão sobe o arquivo em
// `POST /api/sessoes/:id/gravacao` (multipart, campo `file`) com o token do técnico, pela
// mesma regra estrita da API (HTTPS, certificado verificado, sem proxy nem rendezvous), e
// apaga o arquivo local só depois do 2xx. Recusa (4xx) ou falha: o arquivo fica na pasta.
// Desde o #51388 o envio passa por uma fila local persistente (`fila_gravacao`): o que não
// subiu ao fim (programa fechado, PC desligado, rede fora) sobe ao abrir o programa de novo.

#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub use gravacao::*;

#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod fila_gravacao;

#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod gravacao {
    use super::fila_gravacao as fila;
    use super::*;
    use std::io::{Read, Write};
    use std::path::{Path, PathBuf};
    use std::time::Instant;

    const SUFIXO_PARCIAL: &str = ".parcial.mp4";
    const ESPERA_FECHAR: Duration = Duration::from_secs(120);
    const TEMPO_LIMITE_UPLOAD: Duration = Duration::from_secs(60 * 60);
    /// Distância máxima, para trás e para a frente, entre o início da conexão aqui (nome da
    /// pasta) e o da sessão no core. Os dois nascem no mesmo login, com segundos de diferença,
    /// mesmo quando o ⏺ é ligado horas depois, e o daqui já vem no relógio do servidor
    /// (`desvio_do_relogio`): a folga é para a rede e para a resposta sem `Date`.
    const FOLGA_DO_INICIO_SEG: i64 = 120;

    /// Como a empresa grava as sessões (#51387).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ModoDaGravacao {
        /// Não grava pelo Infinity.
        Desligado,
        /// Grava a sessão inteira desde a 1ª imagem; o técnico não vê o ⏺ nem para.
        Sempre,
        /// O técnico vê o ⏺ e decide quando gravar e quando parar.
        Tecnico,
    }

    impl ModoDaGravacao {
        pub fn de_texto(t: &str) -> Option<Self> {
            match t {
                "desligado" => Some(Self::Desligado),
                "sempre" => Some(Self::Sempre),
                "tecnico" => Some(Self::Tecnico),
                _ => None,
            }
        }

        pub fn texto(self) -> &'static str {
            match self {
                Self::Desligado => "desligado",
                Self::Sempre => "sempre",
                Self::Tecnico => "tecnico",
            }
        }
    }

    #[derive(Debug, Clone, PartialEq)]
    pub struct ConfigDaGravacao {
        pub modo: ModoDaGravacao,
        pub max_bytes: u64,
    }

    impl ConfigDaGravacao {
        /// A empresa aceita gravação (sempre ou pelo técnico).
        pub fn grava(&self) -> bool {
            self.modo != ModoDaGravacao::Desligado
        }
    }

    pub(super) fn token_do_tecnico() -> Option<String> {
        let t = token_guardado();
        if t.starts_with(PREFIXO_TOKEN_TECNICO) {
            Some(t)
        } else {
            None
        }
    }

    pub fn ler_config_da_gravacao(corpo: &str) -> Option<ConfigDaGravacao> {
        let v: Value = serde_json::from_str(corpo).ok()?;
        // Core antigo não manda `modo` (ou manda um que este programa não conhece): vale o
        // `gravar`, que o core mantém = (modo sempre).
        let modo = match v["modo"].as_str().and_then(ModoDaGravacao::de_texto) {
            Some(m) => m,
            None if v["gravar"].as_bool()? => ModoDaGravacao::Sempre,
            None => ModoDaGravacao::Desligado,
        };
        Some(ConfigDaGravacao {
            modo,
            max_bytes: v["max_bytes"].as_u64().unwrap_or(0),
        })
    }

    /// Quantos segundos somar ao relógio deste PC para chegar ao do servidor, pelo cabeçalho
    /// `Date` de uma resposta que chegou em `chegou_em` (relógio do PC). Sem `Date` legível: 0.
    pub fn desvio_do_relogio(date: Option<&str>, chegou_em: i64) -> i64 {
        date.and_then(|d| hbb_common::chrono::DateTime::parse_from_rfc2822(d.trim()).ok())
            .map_or(0, |d| d.timestamp() - chegou_em)
    }

    /// Antes de conectar: a empresa do técnico grava as sessões? Sem login no Infinity ou
    /// API fora do ar: None (não grava pelo Infinity). Vai junto o `desvio_do_relogio`.
    pub async fn config_da_gravacao() -> Option<(ConfigDaGravacao, i64)> {
        let token = token_do_tecnico()?;
        let base = api_base();
        if base.is_empty() {
            return None;
        }
        let r = requisicao_estrita(
            "get",
            &format!("{}/api/gravacao/config", base),
            None,
            &[("Authorization".to_owned(), format!("Bearer {}", token))],
            TEMPO_LIMITE_PROVA,
        )
        .await
        .ok()?;
        let desvio = desvio_do_relogio(r.cabecalho("date"), agora());
        if r.status != 200 {
            log::info!("Infinity: sem configuração de gravação (status {})", r.status);
            return None;
        }
        Some((ler_config_da_gravacao(&r.corpo)?, desvio))
    }

    /// Pasta só desta conexão: `<vídeos>/Infinity/<id do computador>-<início em segundos>`.
    /// `inicio` é o da conexão no relógio do servidor, o mesmo do `iniciada_em` do core: com o
    /// do PC errado, a gravação subia na sessão vizinha ou em nenhuma.
    pub fn pasta_da_gravacao(rustdesk_id: &str, inicio: i64) -> String {
        Path::new(&crate::ui_interface::video_save_directory(false))
            .join("Infinity")
            .join(format!("{}-{}", rustdesk_id, inicio))
            .to_string_lossy()
            .to_string()
    }

    fn inicio_da_pasta(pasta: &str) -> Option<i64> {
        let nome = Path::new(pasta).file_name()?.to_str()?;
        nome.rsplit_once('-')?.1.parse().ok()
    }

    /// A sessão do Infinity desta gravação: a do técnico com este computador iniciada mais
    /// perto do início da conexão, a no máximo `FOLGA_DO_INICIO_SEG` dele. Fora disso é outra
    /// sessão (a desta já tem gravação e saiu da lista, ou ainda não chegou ao core): None.
    pub fn escolher_sessao(lista: &str, rustdesk_id: &str, inicio: i64) -> Option<String> {
        let v: Value = serde_json::from_str(lista).ok()?;
        let mut melhor: Option<(i64, String)> = None;
        for s in v.as_array()? {
            if s["rustdesk_id"].as_str() != Some(rustdesk_id) {
                continue;
            }
            let Some(id) = s["id"].as_str().filter(|x| uuid_valido(x)) else {
                continue;
            };
            let Some(quando) = s["iniciada_em"]
                .as_str()
                .and_then(|t| hbb_common::chrono::DateTime::parse_from_rfc3339(t).ok())
                .map(|t| t.timestamp())
            else {
                continue;
            };
            // A mais próxima do início desta gravação: numa reconexão ou com outra aba ao
            // mesmo computador, a mais recente seria a de outra conexão.
            let distancia = (quando - inicio).abs();
            if distancia > FOLGA_DO_INICIO_SEG {
                continue;
            }
            if melhor.as_ref().map_or(true, |(d, _)| distancia < *d) {
                melhor = Some((distancia, id.to_owned()));
            }
        }
        melhor.map(|(_, id)| id)
    }

    /// Os pedaços do multipart (campo `file`, MP4) em volta do arquivo.
    pub fn moldura_multipart(fronteira: &str) -> (String, String) {
        (
            format!(
                "--{}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"gravacao.mp4\"\r\nContent-Type: video/mp4\r\n\r\n",
                fronteira
            ),
            format!("\r\n--{}--\r\n", fronteira),
        )
    }

    fn arquivos(pasta: &Path) -> (Vec<(PathBuf, u64)>, usize) {
        let mut prontos = Vec::new();
        let mut abertos = 0;
        if let Ok(rd) = std::fs::read_dir(pasta) {
            for e in rd.flatten() {
                let nome = e.file_name().to_string_lossy().to_string();
                if nome.ends_with(SUFIXO_PARCIAL) {
                    abertos += 1;
                } else if nome.ends_with(".mp4") {
                    let tamanho = e.metadata().map(|m| m.len()).unwrap_or(0);
                    prontos.push((e.path(), tamanho));
                }
            }
        }
        (prontos, abertos)
    }

    /// Chamada estrita bloqueante (o upload vai em fluxo, sem carregar o arquivo na memória).
    /// `corpo` monta o corpo de novo a cada tentativa de TLS.
    fn requisicao_estrita_bloqueante(
        metodo: &str,
        url: &str,
        cabecalhos: &[(String, String)],
        corpo: &dyn Fn() -> ResultType<Option<reqwest::blocking::Body>>,
        tempo_limite: Duration,
    ) -> ResultType<Resposta> {
        if !url.to_ascii_lowercase().starts_with("https://") {
            bail!("A API do Infinity só é chamada por HTTPS");
        }
        let mut ultimo_erro = None;
        for tls in [TlsType::Rustls, TlsType::NativeTls] {
            let cliente = super::cliente_estrito_bloqueante(tls)?;
            let mut req = match metodo {
                "get" => cliente.get(url),
                "post" => cliente.post(url),
                _ => bail!("Método HTTP não suportado"),
            };
            for (k, v) in cabecalhos {
                req = req.header(k.as_str(), v.as_str());
            }
            if let Some(b) = corpo()? {
                req = req.body(b);
            }
            match req.timeout(tempo_limite).send() {
                Ok(r) => {
                    let status = r.status().as_u16();
                    let corpo = r.text().unwrap_or_default();
                    return Ok(Resposta {
                        status,
                        corpo,
                        cabecalhos: Vec::new(),
                    });
                }
                Err(e) => {
                    let conexao = e.is_connect() || e.is_request();
                    log::warn!(
                        "API do Infinity: falha com {:?} (timeout={}, conexão={})",
                        tls,
                        e.is_timeout(),
                        conexao
                    );
                    ultimo_erro = Some(anyhow!("falha na chamada à API do Infinity"));
                    if e.is_timeout() || !conexao {
                        break;
                    }
                }
            }
        }
        Err(ultimo_erro.unwrap_or_else(|| anyhow!("falha na chamada à API do Infinity")))
    }

    fn mensagem_de_erro(corpo: &str) -> String {
        serde_json::from_str::<Value>(corpo)
            .ok()
            .and_then(|v| v["error"].as_str().map(|s| s.to_owned()))
            .unwrap_or_default()
            .chars()
            .filter(|c| !c.is_control())
            .take(200)
            .collect()
    }

    type Gravador = std::sync::Arc<std::sync::Mutex<Option<scrap::record::Recorder>>>;

    lazy_static::lazy_static! {
        /// Os gravadores vivos de cada pasta (conexão). Fraco: não segura o gravador.
        static ref GRAVADORES: std::sync::Mutex<
            std::collections::HashMap<String, Vec<std::sync::Weak<std::sync::Mutex<Option<scrap::record::Recorder>>>>>,
        > = Default::default();
    }

    /// Indica se esta pasta pertence a uma conexão ainda ativa neste processo.
    fn pasta_ativa(pasta: &str) -> bool {
        GRAVADORES
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(pasta)
    }

    /// Guarda o gravador da empresa desta pasta, para o fim da conexão fechá-lo.
    /// Ao abrir o 1º gravador de uma pasta, registra a pasta na fila persistente em disco:
    /// se o programa travar no meio da sessão, qualquer MP4 já fechado na pasta será
    /// recuperado na próxima abertura.
    pub fn registrar_gravador(rustdesk_id: &str, pasta: &str, gravador: &Gravador) {
        let primeira = {
            let mut g = GRAVADORES.lock().unwrap_or_else(|e| e.into_inner());
            let primeira = !g.contains_key(pasta);
            let v = g.entry(pasta.to_owned()).or_default();
            v.retain(|w| w.strong_count() > 0);
            v.push(std::sync::Arc::downgrade(gravador));
            primeira
        };
        if primeira {
            if let Err(e) = registrar_pasta_ativa(rustdesk_id, pasta) {
                log::warn!(
                    "Infinity: a pasta da gravação não entrou na fila ao abrir gravador: {}",
                    e
                );
            }
        }
    }

    /// Fim da conexão: fecha os gravadores desta pasta pelo mutex deles. A thread de vídeo do
    /// técnico pode ficar presa depois que a janela da sessão fecha (o upstream não a acorda),
    /// então não dá para esperar que ela troque o gravador: fechado aqui, o `.parcial.mp4`
    /// vira `.mp4`. Um quadro que chegue depois não grava (o gravador já é None).
    ///
    /// A chave `pasta` permanece marcada como ativa em `GRAVADORES` até `enviar_gravacao_ao_fim`
    /// atualizar `proxima_em` (ou limpar a pasta vazia), evitando que `rodada_da_fila` escolha
    /// arquivos prematuramente enquanto `drop(antigo)` ainda finaliza o MP4.
    pub fn fechar_gravadores(pasta: &str) {
        let fracos = {
            let mut g = GRAVADORES.lock().unwrap_or_else(|e| e.into_inner());
            g.get_mut(pasta).map(std::mem::take).unwrap_or_default()
        };
        for w in fracos {
            if let Some(g) = w.upgrade() {
                let antigo = g.lock().unwrap_or_else(|e| e.into_inner()).take();
                drop(antigo); // Drop do gravador: finaliza o MP4 e renomeia
            }
        }
    }

    /// Libera a marca de pasta ativa em `GRAVADORES` (depois que `registrar_pasta` persistiu o
    /// estado final da pasta na fila, ou em testes simulando novo processo após crash).
    pub(super) fn desativar_pasta(pasta: &str) {
        GRAVADORES
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(pasta);
    }

    /// Fim da conexão: põe a gravação desta pasta na fila e acorda o envio, numa thread
    /// própria (a do io_loop acaba). A pasta entra na fila (ou tem o prazo atualizado) antes
    /// de ser removida de `GRAVADORES` e antes da thread: evita corrida com `rodada_da_fila`
    /// e garante persistência mesmo se o técnico fechar o programa logo em seguida.
    pub fn enviar_gravacao_ao_fim(rustdesk_id: String, pasta: String) {
        if let Err(e) = registrar_pasta(&rustdesk_id, &pasta) {
            log::warn!("Infinity: a pasta da gravação não entrou na fila: {}", e);
        }
        desativar_pasta(&pasta);
        std::thread::spawn(move || {
            if let Err(e) = enfileirar_gravacao(&rustdesk_id, &pasta) {
                log::warn!("Infinity: gravação não entrou na fila de envio: {}", e);
            }
            acordar_fila();
        });
    }

    /// Ao abrir o programa: reenvia o que ficou na fila (dá um tempo para a rede subir).
    pub fn retomar_gravacoes_pendentes() {
        std::thread::spawn(|| {
            std::thread::sleep(ESPERA_AO_ABRIR);
            acordar_fila();
        });
    }

    const ESPERA_AO_ABRIR: Duration = Duration::from_secs(20);
    /// Entre duas rodadas da fila, no máximo isto (a gravação nova não espera a espera longa).
    const ESPERA_MAXIMA_DA_RODADA: i64 = 60;
    const NOME_DA_FILA: &str = "infinity_gravacoes_pendentes.json";

    /// Uma thread da fila por vez neste processo.
    static TRABALHANDO: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    /// Leitura-alteração-escrita do arquivo da fila.
    static TRAVA_DA_FILA: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Agora, no relógio deste PC.
    pub fn agora() -> i64 {
        hbb_common::chrono::Utc::now().timestamp()
    }

    #[cfg(not(test))]
    fn caminho_da_fila() -> PathBuf {
        Config::path(NOME_DA_FILA)
    }

    /// Nos testes, fora da config de quem roda (a fila de verdade pode estar lá).
    #[cfg(test)]
    fn caminho_da_fila() -> PathBuf {
        std::env::temp_dir()
            .join(format!("infinity-fila-teste-{}", std::process::id()))
            .join(NOME_DA_FILA)
    }

    pub(super) fn ler_fila() -> Vec<fila::Pendente> {
        match std::fs::read_to_string(caminho_da_fila()) {
            Ok(t) => fila::ler(&t),
            Err(_) => Vec::new(),
        }
    }

    /// Lê, altera e grava a fila (arquivo temporário + rename: nunca meio escrito). Erro: a
    /// mudança não chegou ao disco.
    pub(super) fn alterar_fila<R>(
        f: impl FnOnce(&mut Vec<fila::Pendente>) -> R,
    ) -> ResultType<R> {
        let _trava = TRAVA_DA_FILA.lock().unwrap_or_else(|e| e.into_inner());
        let mut lista = ler_fila();
        let r = f(&mut lista);
        let caminho = caminho_da_fila();
        let temporario = caminho.with_extension("json.tmp");
        if let Some(dir) = caminho.parent() {
            std::fs::create_dir_all(dir).ok();
        }
        let gravar = || -> std::io::Result<()> {
            let mut f = std::fs::File::create(&temporario)?;
            f.write_all(fila::escrever(&lista).as_bytes())?;
            f.sync_all()?; // o PC pode desligar logo depois
            drop(f);
            std::fs::rename(&temporario, &caminho)
        };
        match gravar() {
            Ok(()) => Ok(r),
            Err(e) => bail!("a fila de gravações não gravou: {:?}", e.kind()),
        }
    }

    fn pendente_novo(
        rustdesk_id: &str,
        pasta: &str,
        arquivo: String,
        parte: u32,
    ) -> fila::Pendente {
        fila::Pendente {
            pasta: pasta.to_owned(),
            arquivo,
            rustdesk_id: rustdesk_id.to_owned(),
            inicio: inicio_da_pasta(pasta).unwrap_or(0),
            parte,
            sessao: None,
            tentativas: 0,
            proxima_em: 0,
            criado_em: agora(),
        }
    }

    /// Registra a pasta na fila em disco assim que o 1º gravador abre, ainda durante a sessão.
    /// Enquanto a pasta estiver em `GRAVADORES`, `rodada_da_fila` e `acordar_fila` a ignoram;
    /// em caso de crash, o próximo processo encontra `proxima_em` já vencido e recupera os MP4s.
    fn registrar_pasta_ativa(rustdesk_id: &str, pasta: &str) -> ResultType<()> {
        let novo = pendente_novo(rustdesk_id, pasta, pasta.to_owned(), 1);
        alterar_fila(|l| fila::adicionar(l, novo))
    }

    /// Põe a pasta na fila (ou atualiza o prazo de espera se já entrou ao abrir o 1º gravador),
    /// ainda sem os arquivos escolhidos. Se não restou nenhum MP4 nem `.parcial.mp4`, remove a
    /// entrada pendente da pasta (quando existir) e tenta limpar o diretório vazio.
    fn registrar_pasta(rustdesk_id: &str, pasta: &str) -> ResultType<()> {
        let dir = Path::new(pasta);
        let (prontos, abertos) = arquivos(dir);
        if prontos.is_empty() && abertos == 0 {
            std::fs::remove_dir(dir).ok(); // só se estiver vazia
            if ler_fila().iter().any(|p| p.so_a_pasta() && p.pasta == pasta) {
                return alterar_fila(|l| fila::trocar_pasta(l, pasta, None));
            }
            return Ok(());
        }
        let mut novo = pendente_novo(rustdesk_id, pasta, pasta.to_owned(), 1);
        novo.proxima_em = novo.criado_em + ESPERA_FECHAR.as_secs() as i64 + 10;
        alterar_fila(|l| fila::registrar_ou_atualizar_pasta(l, novo))
    }

    /// Espera os gravadores fecharem e põe todos os trechos MP4 prontos da pasta na fila.
    pub(super) fn enfileirar_gravacao(rustdesk_id: &str, pasta: &str) -> ResultType<()> {
        let dir = Path::new(pasta);
        // 1. Espera os gravadores fecharem (o `.parcial.mp4` vira `.mp4` no Drop).
        let t0 = Instant::now();
        loop {
            std::thread::sleep(Duration::from_secs(1));
            let (_, abertos) = arquivos(dir);
            if abertos == 0 || t0.elapsed() > ESPERA_FECHAR {
                break;
            }
        }
        escolher_arquivo(rustdesk_id, pasta)
    }

    /// Põe na fila todos os trechos MP4 prontos da pasta, em ordem cronológica (pelo nome com
    /// timestamp gerado pelo gravador), numerados como partes 1, 2, ..., até `MAX_PARTES`.
    pub(super) fn escolher_arquivo(rustdesk_id: &str, pasta: &str) -> ResultType<()> {
        let dir = Path::new(pasta);
        let (mut prontos, abertos) = arquivos(dir);
        prontos.retain(|(_, tamanho)| *tamanho > 0);
        if prontos.is_empty() {
            std::fs::remove_dir(dir).ok(); // só se estiver vazia
            log::info!("Infinity: sessão sem gravação em MP4 para enviar");
            return alterar_fila(|l| fila::trocar_pasta_por_partes(l, pasta, Vec::new()));
        }
        // Os arquivos nascem com carimbo `%Y%m%d%H%M%S%3f` no nome: ordem lexicográfica = cronológica.
        prontos.sort_by(|a, b| a.0.file_name().cmp(&b.0.file_name()));
        let limite = fila::MAX_PARTES as usize;
        if prontos.len() > limite {
            log::warn!(
                "Infinity: {} trechos MP4 nesta sessão (limite {}); os excedentes ficam na pasta",
                prontos.len(),
                limite
            );
            prontos.truncate(limite);
        }
        if abertos > 0 {
            log::warn!(
                "Infinity: {} trecho(s) ainda aberto(s) na pasta da sessão; subindo {} pronto(s)",
                abertos,
                prontos.len()
            );
        }
        let total_bytes: u64 = prontos.iter().map(|(_, t)| *t).sum();
        log::info!(
            "Infinity: {} trecho(s) de gravação pronto(s) ({} bytes no total); na fila de envio",
            prontos.len(),
            total_bytes
        );
        let partes: Vec<_> = prontos
            .iter()
            .enumerate()
            .map(|(idx, (arquivo, _))| {
                pendente_novo(
                    rustdesk_id,
                    pasta,
                    arquivo.to_string_lossy().to_string(),
                    (idx + 1) as u32,
                )
            })
            .collect();
        alterar_fila(|l| fila::trocar_pasta_por_partes(l, pasta, partes))
    }

    /// Calcula a próxima execução da fila ignorando pastas de sessões ainda ativas no processo.
    pub(super) fn proxima_vez_inativos(
        lista: &[fila::Pendente],
        ativa: impl Fn(&str) -> bool,
    ) -> Option<i64> {
        let inativos: Vec<_> = lista
            .iter()
            .filter(|p| !(p.so_a_pasta() && ativa(&p.pasta)))
            .cloned()
            .collect();
        fila::proxima_vez(&inativos)
    }

    /// Roda a fila numa thread própria, se ainda não estiver rodando neste processo. A thread
    /// dorme entre as rodadas e acaba quando não há itens inativos pendentes.
    fn acordar_fila() {
        if TRABALHANDO.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        std::thread::spawn(|| loop {
            rodada_da_fila();
            let proxima = proxima_vez_inativos(&ler_fila(), pasta_ativa);
            let Some(proxima) = proxima else {
                TRABALHANDO.store(false, std::sync::atomic::Ordering::SeqCst);
                // Entrou alguém entre a leitura e o store: segue, se ninguém pegou a vez.
                if proxima_vez_inativos(&ler_fila(), pasta_ativa).is_none()
                    || TRABALHANDO.swap(true, std::sync::atomic::Ordering::SeqCst)
                {
                    return;
                }
                continue;
            };
            let espera = (proxima - agora()).clamp(1, ESPERA_MAXIMA_DA_RODADA);
            std::thread::sleep(Duration::from_secs(espera as u64));
        });
    }

    pub(super) enum Passo {
        /// Sai da fila; `apagar`: o arquivo local também (o core já tem a gravação).
        Sair { apagar: bool },
        /// Fica na fila com estes dados (sessão achada, tentativas, próxima vez).
        Ficar(fila::Pendente),
    }

    pub(super) fn rodada_da_fila() {
        rodada_da_fila_para(None, agora, tentar_envio);
    }

    pub(super) fn rodada_da_fila_para(
        pasta_filtro: Option<&str>,
        agora_fn: impl Fn() -> i64,
        mut enviar: impl FnMut(fila::Pendente) -> Passo,
    ) {
        let lista = ler_fila();
        if lista.is_empty() {
            return;
        }
        for p in lista
            .into_iter()
            .filter(|p| pasta_filtro.map_or(true, |f| p.pasta == f) && fila::na_hora(p, agora_fn()))
        {
            if p.so_a_pasta() {
                // Sessão ainda ativa neste processo: aguarda o encerramento para escolher o arquivo.
                if pasta_ativa(&p.pasta) {
                    continue;
                }
                // O programa fechou ou travou antes de escolher o arquivo; ele vai na próxima rodada.
                if let Err(e) = escolher_arquivo(&p.rustdesk_id, &p.pasta) {
                    log::warn!("Infinity: {}", e);
                }
                continue;
            }
            // Releia do disco antes de enviar: uma parte anterior desta mesma rodada pode ter
            // propagado a `sessao` para os demais trechos da mesma pasta.
            let Some(atual) = ler_fila().into_iter().find(|x| x.arquivo == p.arquivo) else {
                continue;
            };
            if !fila::na_hora(&atual, agora_fn()) {
                continue;
            }
            let passo = enviar(atual.clone());
            if let Passo::Sair { apagar: true } = passo {
                if let Err(e) = std::fs::remove_file(&atual.arquivo) {
                    log::warn!(
                        "Infinity: gravação enviada, mas não apagada: {:?}",
                        e.kind()
                    );
                }
                std::fs::remove_dir(&atual.pasta).ok(); // só se estiver vazia
            }
            let gravou = alterar_fila(|l| {
                let i = l.iter().position(|x| x.arquivo == atual.arquivo);
                match (i, passo) {
                    (Some(i), Passo::Sair { .. }) => {
                        l.remove(i);
                    }
                    (Some(i), Passo::Ficar(novo)) => l[i] = novo,
                    (None, _) => {}
                }
            });
            if let Err(e) = gravou {
                log::warn!("Infinity: {}", e);
            }
        }
    }

    fn adiar(mut p: fila::Pendente, motivo: &str) -> Passo {
        fila::adiar(&mut p, agora());
        log::info!(
            "Infinity: gravação não enviada agora ({}); tentativa {}, de novo em {} s",
            motivo,
            p.tentativas,
            fila::espera_apos(p.tentativas)
        );
        Passo::Ficar(p)
    }

    /// Uma tentativa de envio de um pendente: nada aqui apaga arquivo nem tira da fila.
    fn tentar_envio(p: fila::Pendente) -> Passo {
        let tamanho = match std::fs::metadata(&p.arquivo) {
            Ok(m) => m.len(),
            Err(_) => {
                log::warn!("Infinity: gravação da fila não está mais no disco; sai da fila");
                return Passo::Sair { apagar: false };
            }
        };
        if fila::vencida(&p, agora()) {
            log::warn!("Infinity: gravação na fila há mais de 8 dias; sai da fila e o arquivo fica na pasta");
            return Passo::Sair { apagar: false };
        }
        let Some(token) = token_do_tecnico() else {
            return adiar(p, "técnico sem login no Infinity");
        };
        let base = api_base();
        if base.is_empty() {
            return adiar(p, "sem API do Infinity");
        }
        let autorizacao = ("Authorization".to_owned(), format!("Bearer {}", token));
        let arquivo = p.arquivo.clone();
        let parte = p.parte;
        enviar_pendente(
            p,
            tamanho,
            |p| buscar_sessao(&base, &autorizacao, &p.rustdesk_id, p.inicio),
            |sessao| postar_gravacao(&base, &autorizacao, sessao, &arquivo, tamanho, parte),
        )
    }

    /// Monta a URL de upload da gravação: parte 1 usa a rota sem query (compatível com core antigo),
    /// partes 2+ enviam `?parte=N`.
    pub(super) fn url_upload_gravacao(base: &str, sessao: &str, parte: u32) -> String {
        if parte <= 1 {
            format!("{}/api/sessoes/{}/gravacao", base, sessao)
        } else {
            format!("{}/api/sessoes/{}/gravacao?parte={}", base, sessao, parte)
        }
    }

    /// Sobe o arquivo em fluxo, sem carregá-lo na memória.
    fn postar_gravacao(
        base: &str,
        autorizacao: &(String, String),
        sessao: &str,
        arquivo: &str,
        tamanho: u64,
        parte: u32,
    ) -> ResultType<Resposta> {
        let fronteira = format!(
            "infinity-{}",
            &sha256_hex(&format!("{}{}{}{:?}", sessao, parte, tamanho, Instant::now()))[..32]
        );
        let (antes, depois) = moldura_multipart(&fronteira);
        let total = antes.len() as u64 + tamanho + depois.len() as u64;
        let corpo = || -> ResultType<Option<reqwest::blocking::Body>> {
            let f = std::fs::File::open(arquivo)?;
            let leitor = std::io::Cursor::new(antes.clone().into_bytes())
                .chain(f.take(tamanho))
                .chain(std::io::Cursor::new(depois.clone().into_bytes()));
            Ok(Some(reqwest::blocking::Body::sized(leitor, total)))
        };
        let cabecalhos = [
            autorizacao.clone(),
            (
                "Content-Type".to_owned(),
                format!("multipart/form-data; boundary={}", fronteira),
            ),
        ];
        let url = url_upload_gravacao(base, sessao, parte);
        requisicao_estrita_bloqueante("post", &url, &cabecalhos, &corpo, TEMPO_LIMITE_UPLOAD)
    }

    /// O envio de um pendente: acha a sessão, guarda-a na fila e só então sobe o arquivo.
    /// `buscar` e `postar` são a rede (os testes põem as deles).
    pub(super) fn enviar_pendente(
        mut p: fila::Pendente,
        tamanho: u64,
        buscar: impl FnOnce(&fila::Pendente) -> Option<String>,
        postar: impl FnOnce(&str) -> ResultType<Resposta>,
    ) -> Passo {
        // A sessão do Infinity (a auditoria do computador pode chegar um pouco depois).
        if p.sessao.is_none() {
            match buscar(&p) {
                Some(s) => p.sessao = Some(s),
                None => return adiar(p, "sessão do Infinity ainda não encontrada"),
            }
            // Antes do POST: se o programa fechar com a gravação já no core, o reenvio vai à
            // mesma sessão e recebe o 409 dela. Também propaga a sessão às outras partes da pasta.
            if let Err(e) = guardar_sessao(&p) {
                return adiar(p, &format!("sessão não guardada: {}", e));
            }
        }
        let Some(sessao) = p.sessao.clone() else {
            return adiar(p, "sem sessão");
        };
        let r = match postar(&sessao) {
            Ok(r) => r,
            Err(_) => return adiar(p, "falha de rede"),
        };
        match fila::classificar_parte(r.status, &r.corpo, tamanho, p.parte) {
            fila::Desfecho::Enviada => {
                log::info!(
                    "Infinity: gravação da sessão enviada (parte {}, {} bytes)",
                    p.parte,
                    tamanho
                );
                Passo::Sair { apagar: true }
            }
            fila::Desfecho::JaEnviadaEstaMesma => {
                log::info!(
                    "Infinity: a gravação desta sessão (parte {}) já estava no Infinity (mesmo tamanho); apagada daqui",
                    p.parte
                );
                Passo::Sair { apagar: true }
            }
            fila::Desfecho::JaEnviadaOutra => {
                log::warn!(
                    "Infinity: a sessão já tem outra gravação no Infinity (parte {}); sai da fila e o arquivo fica na pasta",
                    p.parte
                );
                Passo::Sair { apagar: false }
            }
            fila::Desfecho::Recusada => {
                log::warn!(
                    "Infinity: o Infinity recusou a gravação (parte {}, status {}: {}); sai da fila e o arquivo fica na pasta",
                    p.parte,
                    r.status,
                    mensagem_de_erro(&r.corpo)
                );
                Passo::Sair { apagar: false }
            }
            fila::Desfecho::TentarDepois => adiar(p, &format!("status {}", r.status)),
        }
    }

    fn guardar_sessao(p: &fila::Pendente) -> ResultType<()> {
        let Some(ref sessao) = p.sessao else {
            bail!("sem sessão para guardar");
        };
        let guardou = alterar_fila(|l| {
            fila::propagar_sessao_da_pasta(l, &p.pasta, &p.arquivo, sessao)
        })?;
        if !guardou {
            bail!("a gravação não está na fila");
        }
        Ok(())
    }

    /// A sessão desta gravação entre as do técnico que ainda aceitam gravação (7 dias,
    /// incluindo sessões que já receberam a parte 1). Core antigo sem a rota ou sem a
    /// sessão na lista cai em `recentes` (15 min).
    fn buscar_sessao(
        base: &str,
        autorizacao: &(String, String),
        rustdesk_id: &str,
        inicio: i64,
    ) -> Option<String> {
        let sem_corpo = || -> ResultType<Option<reqwest::blocking::Body>> { Ok(None) };
        for rota in ["sem-gravacao?multiplas=1", "recentes"] {
            let r = requisicao_estrita_bloqueante(
                "get",
                &format!("{}/api/sessoes/{}", base, rota),
                std::slice::from_ref(autorizacao),
                &sem_corpo,
                TEMPO_LIMITE,
            )
            .ok()?;
            match r.status {
                200 => {
                    if let Some(id) = escolher_sessao(&r.corpo, rustdesk_id, inicio) {
                        return Some(id);
                    }
                    continue;
                }
                404 => continue,
                _ => return None,
            }
        }
        None
    }
}

#[cfg(test)]
mod test {
    use super::*;

    /// Senha digitada: o 2º login da conexão vem sem a prova, e a auditoria ainda a leva.
    #[test]
    fn prova_vale_para_os_logins_seguintes_da_conexao() {
        let p1 = format!("{}{}", PREFIXO_PROVA, "A".repeat(43));
        let p2 = format!("{}{}", PREFIXO_PROVA, "B".repeat(43));
        let mut g = None;
        assert_eq!(prova_da_conexao(&mut g, "700000001", ""), "");
        assert_eq!(prova_da_conexao(&mut g, "700000001", &p1), p1);
        // senha errada e depois a certa
        assert_eq!(prova_da_conexao(&mut g, "700000001", ""), p1);
        assert_eq!(prova_da_conexao(&mut g, "700000001", ""), p1);
        // fora do formato não toma o lugar da boa; uma nova, sim
        assert_eq!(prova_da_conexao(&mut g, "700000001", "irp_curta"), p1);
        assert_eq!(prova_da_conexao(&mut g, "700000001", &p2), p2);
        // outro id na mesma conexão não herda a prova, nem a devolve ao primeiro
        assert_eq!(prova_da_conexao(&mut g, "700000002", ""), "");
        assert_eq!(prova_da_conexao(&mut g, "700000001", ""), "");
    }

    #[test]
    fn valida_tokens() {
        let t = format!("ird_{}", "A".repeat(43));
        assert!(token_valido(&t, PREFIXO_SEGREDO));
        assert!(!token_valido(&t, "irk_"));
        assert!(!token_valido(
            &format!("ird_{}", "A".repeat(42)),
            PREFIXO_SEGREDO
        ));
        assert!(!token_valido(
            &format!("ird_{}=", "A".repeat(42)),
            PREFIXO_SEGREDO
        ));
        assert!(!token_valido(
            &format!("ird_{}é", "A".repeat(41)),
            PREFIXO_SEGREDO
        ));
        assert!(!token_valido(PEDIDO_DE_SEGREDO, PREFIXO_SEGREDO));
    }

    #[test]
    fn chave_da_empresa() {
        let corpo = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_abcde";
        let k = format!("irk_{}", corpo);
        assert_eq!(chave_colada(&k).as_deref(), Some(k.as_str()));
        assert_eq!(
            chave_colada(&format!("  {}\r\n", k)).as_deref(),
            Some(k.as_str())
        );
        assert!(chave_colada(&format!("ird_{}", corpo)).is_none());
        assert!(chave_colada(&format!("irk_{}x", corpo)).is_none());
        assert!(chave_colada(&format!("irk_{} host=evil", corpo)).is_none());
        assert!(chave_colada("").is_none());
    }

    #[test]
    fn url_da_base() {
        let b = "https://gateway.exemplo.com.br/core/remote";
        assert!(e_da_base(b, b));
        assert!(e_da_base(&format!("{}/api/heartbeat", b), b));
        assert!(e_da_base(&format!("{}?x=1", b), b));
        // outro host com o mesmo começo não é a API do Infinity
        assert!(!e_da_base(
            "https://gateway.exemplo.com.br/core/remotex/api",
            b
        ));
        assert!(!e_da_base(
            "https://gateway.exemplo.com.br.evil.io/core/remote/api",
            b
        ));
        // :443 explícito é o mesmo destino (na URL ou na base)
        assert_eq!(
            sem_porta_padrao("https://gateway.exemplo.com.br:443/core/remote/api/sysinfo"),
            format!("{}/api/sysinfo", b)
        );
        assert_eq!(
            prefixo_de_url("https://Gateway.exemplo.com.br:443/core/remote/").as_deref(),
            Some(b)
        );
        assert_eq!(sem_porta_padrao("https://h:4430/x"), "https://h:4430/x");
        assert_eq!(sem_porta_padrao("http://h:443/x"), "http://h:443/x");
        assert_eq!(sem_porta_padrao("https://h:443"), "https://h");
        assert!(prefixo_de_url("https://admin.rustdesk.com").is_none());
        assert!(prefixo_de_url("  ").is_none());
        assert_eq!(
            prefixo_de_url("https://A.b/c/").as_deref(),
            Some("https://a.b/c")
        );
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    const SESSAO_1: &str = "11111111-1111-4111-8111-111111111111";
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    const SESSAO_2: &str = "22222222-2222-4222-8222-222222222222";

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn lista_com_uma_sessao(id: &str, iniciada_em: i64) -> String {
        format!(
            r#"[{{"id":"{}","rustdesk_id":"900000001","iniciada_em":"{}"}}]"#,
            id,
            hbb_common::chrono::DateTime::from_timestamp(iniciada_em, 0)
                .unwrap()
                .to_rfc3339()
        )
    }

    /// Pasta de vídeos de uma conexão, com os arquivos pedidos (nome, bytes).
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn pasta_de_teste(teste: &str, inicio: i64, arquivos: &[(&str, usize)]) -> std::path::PathBuf {
        let pasta = std::env::temp_dir()
            .join(format!("infinity-videos-teste-{}-{}", std::process::id(), teste))
            .join(format!("900000001-{}", inicio));
        std::fs::create_dir_all(&pasta).unwrap();
        for (nome, bytes) in arquivos {
            std::fs::write(pasta.join(nome), vec![0u8; *bytes]).unwrap();
        }
        pasta
    }

    /// A gravação de S1 chega ao core e o programa fecha antes de tirá-la da fila. Ao reabrir,
    /// a lista do core só tem S2: o reenvio tem de ir a S1 (que responde 409), nunca a S2.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[test]
    fn gravacao_ja_enviada_nao_sobe_em_outra_sessao() {
        let arquivo = "/v/Infinity/900000001-1795600000/ja-enviada.mp4".to_owned();
        let na_fila = || {
            ler_fila()
                .into_iter()
                .find(|p| p.arquivo == arquivo)
                .unwrap()
        };
        let novo = fila_gravacao::Pendente {
            pasta: "/v/Infinity/900000001-1795600000".to_owned(),
            arquivo: arquivo.clone(),
            parte: 1,
            rustdesk_id: "900000001".to_owned(),
            inicio: 1_795_600_000,
            sessao: None,
            tentativas: 0,
            // a thread da fila de outro teste não mexe neste
            proxima_em: i64::MAX,
            criado_em: 1_795_600_000,
        };
        alterar_fila(|l| fila_gravacao::adicionar(l, novo)).unwrap();

        let resposta = |status: u16, corpo: &str| Resposta {
            status,
            corpo: corpo.to_owned(),
            cabecalhos: Vec::new(),
        };
        let mut no_disco_no_post = None;
        let _o_programa_fecha_aqui = enviar_pendente(
            na_fila(),
            10,
            |_| Some(SESSAO_1.to_owned()),
            |_| {
                no_disco_no_post = na_fila().sessao;
                Ok(resposta(201, "{}"))
            },
        );

        let mut subiu_em = String::new();
        let passo = enviar_pendente(
            na_fila(),
            10,
            |_| Some(SESSAO_2.to_owned()),
            |sessao| {
                subiu_em = sessao.to_owned();
                Ok(resposta(409, r#"{"codigo":"ja-enviada","bytes":10}"#))
            },
        );
        assert_eq!(subiu_em, SESSAO_1);
        assert_eq!(no_disco_no_post.as_deref(), Some(SESSAO_1));
        assert!(matches!(passo, Passo::Sair { apagar: true }));
    }

    /// Duas conexões ao mesmo computador com 40 s entre elas, no PC com o relógio errado: cada
    /// gravação acha a própria sessão, porque o início vai no relógio do servidor.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[test]
    fn gravacao_acha_a_sessao_com_o_relogio_do_pc_errado() {
        let data = |t: i64| {
            hbb_common::chrono::DateTime::from_timestamp(t, 0)
                .unwrap()
                .format("%a, %d %b %Y %H:%M:%S GMT")
                .to_string()
        };
        let s1 = 1_795_600_000;
        let s2 = s1 + 40;
        let (a, b) = (
            lista_com_uma_sessao(SESSAO_1, s1),
            lista_com_uma_sessao(SESSAO_2, s2),
        );
        let lista = format!("{},{}", &a[..a.len() - 1], &b[1..]);
        // Sem a correção, 30 s de adiantamento bastam para trocar a 1ª gravação de sessão.
        assert_eq!(
            escolher_sessao(&lista, "900000001", s1 + 30).as_deref(),
            Some(SESSAO_2)
        );
        for erro in [-3 * 3600, -300, -30, 0, 30, 80, 300, 3 * 3600] {
            for (quando, sessao) in [(s1, SESSAO_1), (s2, SESSAO_2)] {
                // A resposta chega 2 s depois do início da conexão.
                let desvio = desvio_do_relogio(Some(&data(quando + 2)), quando + 2 + erro);
                let pasta = pasta_da_gravacao("900000001", quando + erro + desvio);
                let inicio = pasta.rsplit_once('-').unwrap().1.parse().unwrap();
                assert_eq!(
                    escolher_sessao(&lista, "900000001", inicio).as_deref(),
                    Some(sessao),
                    "relógio do PC com {} s de erro",
                    erro
                );
            }
        }
        // Sem `Date`, ou ilegível, vale o relógio do PC.
        assert_eq!(desvio_do_relogio(None, s1), 0);
        assert_eq!(desvio_do_relogio(Some("ontem"), s1), 0);
    }

    /// Sem conseguir guardar a sessão na fila (aqui, o pendente não está nela), não sobe nada.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[test]
    fn gravacao_nao_sobe_sem_a_sessao_guardada() {
        let p = fila_gravacao::Pendente {
            pasta: "/v/Infinity/900000001-1795600000".to_owned(),
            arquivo: "/v/Infinity/900000001-1795600000/fora-da-fila.mp4".to_owned(),
            rustdesk_id: "900000001".to_owned(),
            inicio: 1_795_600_000,
            parte: 1,
            sessao: None,
            tentativas: 0,
            proxima_em: 0,
            criado_em: 1_795_600_000,
        };
        let mut subiu = false;
        let passo = enviar_pendente(
            p,
            10,
            |_| Some(SESSAO_1.to_owned()),
            |_| {
                subiu = true;
                bail!("rede")
            },
        );
        assert!(!subiu);
        assert!(matches!(passo, Passo::Ficar(_)));
    }

    /// Modo "O técnico decide": o ⏺ 3 h depois de conectar. O início que vai à fila é o da
    /// conexão (nome da pasta), não o do arquivo, então a sessão longa continua achada.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[test]
    fn gravacao_ligada_no_meio_acha_a_sessao_longa() {
        let conexao = 1_795_600_000;
        let pasta = pasta_de_teste("no-meio", conexao, &[("ligada-3h-depois.mp4", 10)]);
        let pasta = pasta.to_string_lossy().to_string();
        enfileirar_gravacao("900000001", &pasta).unwrap();
        let p = ler_fila().into_iter().find(|p| p.pasta == pasta).unwrap();
        assert_eq!(p.inicio, conexao);

        let longa = lista_com_uma_sessao(SESSAO_1, conexao - 5);
        let outra = lista_com_uma_sessao(SESSAO_2, conexao + 3 * 3600);
        let lista = format!("{},{}", &longa[..longa.len() - 1], &outra[1..]);
        assert_eq!(
            escolher_sessao(&lista, &p.rustdesk_id, p.inicio).as_deref(),
            Some(SESSAO_1)
        );
    }

    /// O técnico fecha o programa logo depois da sessão: quando `enviar_gravacao_ao_fim` volta,
    /// a gravação já tem de estar no disco da fila (a thread dela pode não chegar a rodar).
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[test]
    fn gravacao_esta_na_fila_assim_que_a_sessao_acaba() {
        let pasta = pasta_de_teste("fecha-logo", 1_795_600_100, &[("a.mp4", 10), ("b.mp4", 20)]);
        let nome = pasta.to_string_lossy().to_string();
        let na_fila = || -> Vec<_> { ler_fila().into_iter().filter(|p| p.pasta == nome).collect() };

        enviar_gravacao_ao_fim("900000001".to_owned(), nome.clone());
        let logo = na_fila();
        assert_eq!(logo.len(), 1, "a gravação não está na fila ao fim da sessão");
        assert_eq!(logo[0].inicio, 1_795_600_100);

        // Com o programa aberto, todos os trechos MP4 entram em ordem como partes da sessão.
        std::thread::sleep(Duration::from_secs(3));
        let depois = na_fila();
        assert_eq!(depois.len(), 2);
        assert_eq!(
            (depois[0].arquivo.as_str(), depois[0].parte),
            (pasta.join("a.mp4").to_string_lossy().as_ref(), 1)
        );
        assert_eq!(
            (depois[1].arquivo.as_str(), depois[1].parte),
            (pasta.join("b.mp4").to_string_lossy().as_ref(), 2)
        );
    }

    /// Ao reabrir, a pasta registrada vira todos os trechos MP4 prontos dela em ordem; o
    /// `.parcial.mp4` que nunca fechou não sobe, e a pasta sem MP4 pronto sai da fila.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[test]
    fn gravacao_registrada_pela_pasta_e_retomada() {
        let retomar = |teste: &str, inicio: i64, arquivos: &[(&str, usize)]| {
            let nome = pasta_de_teste(teste, inicio, arquivos)
                .to_string_lossy()
                .to_string();
            let registrada = fila_gravacao::Pendente {
                pasta: nome.clone(),
                arquivo: nome.clone(),
                rustdesk_id: "900000001".to_owned(),
                inicio,
                parte: 1,
                sessao: None,
                tentativas: 0,
                // a thread da fila de outro teste não mexe neste
                proxima_em: i64::MAX,
                criado_em: inicio,
            };
            alterar_fila(|l| fila_gravacao::adicionar(l, registrada)).unwrap();
            escolher_arquivo("900000001", &nome).unwrap();
            ler_fila()
                .into_iter()
                .filter(|p| p.pasta == nome)
                .collect::<Vec<_>>()
        };
        let mp4s = [("a.mp4", 10), ("b.mp4", 20), ("c.parcial.mp4", 30)];
        let fila = retomar("retoma", 1_795_600_200, &mp4s);
        assert_eq!(fila.len(), 2);
        assert!(fila[0].arquivo.ends_with("a.mp4") && fila[0].parte == 1);
        assert!(fila[1].arquivo.ends_with("b.mp4") && fila[1].parte == 2);
        assert_eq!(fila[0].criado_em, 1_795_600_200);
        assert_eq!(fila[1].criado_em, 1_795_600_200);

        assert!(retomar("so-parcial", 1_795_600_300, &[("c.parcial.mp4", 30)]).is_empty());
    }

    /// Ao abrir o 1º gravador, a pasta já vai para a fila em disco. Enquanto a sessão segue
    /// ativa (e durante `fechar_gravadores`), `rodada_da_fila` e `proxima_vez_inativos` ignoram
    /// a pasta; em caso de crash (novo processo sem `GRAVADORES`), o MP4 já fechado é recuperado.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[test]
    fn pasta_entra_na_fila_ao_abrir_primeiro_gravador_e_resiste_a_crash() {
        let pasta = pasta_de_teste("crash-meio", 1_795_600_400, &[("trecho1.mp4", 42)]);
        let nome = pasta.to_string_lossy().to_string();
        let na_fila = || -> Vec<_> { ler_fila().into_iter().filter(|p| p.pasta == nome).collect() };

        let gravador: std::sync::Arc<std::sync::Mutex<Option<scrap::record::Recorder>>> =
            Default::default();
        registrar_gravador("900000001", &nome, &gravador);

        // 1. Logo ao abrir o gravador, a pasta já está persistida na fila (so_a_pasta).
        let logo = na_fila();
        assert_eq!(logo.len(), 1);
        assert!(logo[0].so_a_pasta());

        // 2. Enquanto ativa (inclusive após fechar_gravadores e antes de enviar_gravacao_ao_fim),
        //    não agenda acordar_fila (sem busy-loop) nem escolhe arquivo prematuramente.
        assert_eq!(proxima_vez_inativos(&logo, |p| p == nome), None);
        rodada_da_fila();
        fechar_gravadores(&nome);
        rodada_da_fila();
        let durante = na_fila();
        assert_eq!(durante.len(), 1);
        assert!(
            durante[0].so_a_pasta(),
            "sessão ativa ou fechando gravadores não deve escolher arquivo prematuramente"
        );

        // 3. Simula crash: novo processo não tem a pasta em GRAVADORES e não chamou enviar_gravacao_ao_fim.
        desativar_pasta(&nome);
        assert_eq!(proxima_vez_inativos(&durante, |_| false), Some(0));
        rodada_da_fila();
        let recuperado = na_fila();
        assert_eq!(recuperado.len(), 1);
        assert!(
            !recuperado[0].so_a_pasta(),
            "após crash, a retomada deve promover o MP4 finalizado"
        );
        assert_eq!(
            recuperado[0].arquivo,
            pasta.join("trecho1.mp4").to_string_lossy()
        );

        alterar_fila(|l| l.retain(|p| p.pasta != nome)).unwrap();
    }

    /// Ciclo normal completo com arquivos (registrar_gravador -> fechar_gravadores -> enviar_gravacao_ao_fim):
    /// atualiza `proxima_em` antes de liberar a pasta, preserva `criado_em` e não duplica entrada.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[test]
    fn ciclo_normal_atualiza_prazo_e_nao_duplica_pasta() {
        let pasta = pasta_de_teste("normal-com-mp4", 1_795_600_450, &[("a.mp4", 10), ("b.mp4", 50)]);
        let nome = pasta.to_string_lossy().to_string();
        let na_fila = || -> Vec<_> { ler_fila().into_iter().filter(|p| p.pasta == nome).collect() };

        let gravador: std::sync::Arc<std::sync::Mutex<Option<scrap::record::Recorder>>> =
            Default::default();
        registrar_gravador("900000001", &nome, &gravador);
        let criado_inicial = na_fila()[0].criado_em;

        fechar_gravadores(&nome);
        enviar_gravacao_ao_fim("900000001".to_owned(), nome.clone());
        let logo_apos_fim = na_fila();
        assert_eq!(logo_apos_fim.len(), 1);
        assert_eq!(logo_apos_fim[0].criado_em, criado_inicial);
        assert!(logo_apos_fim[0].proxima_em > criado_inicial);

        std::thread::sleep(Duration::from_secs(3));
        let depois = na_fila();
        assert_eq!(depois.len(), 2);
        assert_eq!(depois[0].arquivo, pasta.join("a.mp4").to_string_lossy());
        assert_eq!(depois[0].parte, 1);
        assert_eq!(depois[0].criado_em, criado_inicial);
        assert_eq!(depois[1].arquivo, pasta.join("b.mp4").to_string_lossy());
        assert_eq!(depois[1].parte, 2);
        assert_eq!(depois[1].criado_em, criado_inicial);

        alterar_fila(|l| l.retain(|p| p.pasta != nome)).unwrap();
    }

    /// Múltiplos trechos na mesma sessão: sobem todos em ordem (partes 1, 2, 3), compartilham a
    /// mesma sessão descoberta na fila e a parte 2+ nunca é apagada em 409 de servidor antigo.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[test]
    fn multiplos_trechos_entram_em_ordem_e_compartilham_sessao() {
        let pasta = pasta_de_teste(
            "varias-partes",
            1_795_600_600,
            &[
                ("outgoing_900_20261217120001000_display0_vp9.mp4", 15),
                ("outgoing_900_20261217120003000_display0_vp9.mp4", 25),
                ("outgoing_900_20261217120002000_display0_vp9.mp4", 5),
            ],
        );
        let nome = pasta.to_string_lossy().to_string();
        escolher_arquivo("900000001", &nome).unwrap();
        let na_fila = || -> Vec<_> { ler_fila().into_iter().filter(|p| p.pasta == nome).collect() };
        let itens = na_fila();
        assert_eq!(itens.len(), 3);
        assert!(itens[0].arquivo.ends_with("120001000_display0_vp9.mp4") && itens[0].parte == 1);
        assert!(itens[1].arquivo.ends_with("120002000_display0_vp9.mp4") && itens[1].parte == 2);
        assert!(itens[2].arquivo.ends_with("120003000_display0_vp9.mp4") && itens[2].parte == 3);

        // URL de upload: parte 1 sem query (legado), partes 2+ com ?parte=N.
        assert_eq!(
            url_upload_gravacao("https://api.exemplo/core/remote", SESSAO_1, 1),
            format!("https://api.exemplo/core/remote/api/sessoes/{}/gravacao", SESSAO_1)
        );
        assert_eq!(
            url_upload_gravacao("https://api.exemplo/core/remote", SESSAO_1, 2),
            format!("https://api.exemplo/core/remote/api/sessoes/{}/gravacao?parte=2", SESSAO_1)
        );

        // Ao enviar parte 1, a sessão achada é propagada para as partes 2 e 3 na fila.
        let resposta = |status: u16, corpo: &str| Resposta {
            status,
            corpo: corpo.to_owned(),
            cabecalhos: Vec::new(),
        };
        let p1_passo = enviar_pendente(
            itens[0].clone(),
            15,
            |_| Some(SESSAO_1.to_owned()),
            |_| Ok(resposta(200, r#"{"gravada":true,"parte":1}"#)),
        );
        assert!(matches!(p1_passo, Passo::Sair { apagar: true }));
        let apos_p1 = na_fila();
        assert_eq!(apos_p1[1].sessao.as_deref(), Some(SESSAO_1));
        assert_eq!(apos_p1[2].sessao.as_deref(), Some(SESSAO_1));

        // Parte 2 num servidor antigo (409 sem `parte`) preserva o arquivo local (apagar: false).
        let p2_antigo = enviar_pendente(
            apos_p1[1].clone(),
            5,
            |_| panic!("já tem sessão propagada"),
            |_| Ok(resposta(409, r#"{"codigo":"ja-enviada","bytes":5}"#)),
        );
        assert!(matches!(p2_antigo, Passo::Sair { apagar: false }));

        // Parte 2 num servidor novo (409 com `parte: 2` e mesmo tamanho) apaga com segurança.
        let p2_novo = enviar_pendente(
            apos_p1[1].clone(),
            5,
            |_| panic!("já tem sessão propagada"),
            |_| Ok(resposta(409, r#"{"codigo":"ja-enviada","parte":2,"bytes":5}"#)),
        );
        assert!(matches!(p2_novo, Passo::Sair { apagar: true }));

        alterar_fila(|l| l.retain(|p| p.pasta != nome)).unwrap();
    }

    /// Na mesma rodada da fila, quando a Parte 1 descobre e propaga a sessão no disco,
    /// a Parte 2 relê a fila atualizada e já recebe `sessao == Some(...)` (sem refazer
    /// busca nem sobrescrever a sessão propagada com `None` em caso de adiamento).
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[test]
    fn rodada_da_fila_usa_sessao_propagada_pela_parte_1_na_mesma_rodada() {
        let pasta = pasta_de_teste(
            "mesma-rodada",
            1_795_600_460,
            &[
                ("outgoing_900000001_20261217120001000_display0_vp9.mp4", 10),
                ("outgoing_900000001_20261217120002000_display0_vp9.mp4", 12),
            ],
        );
        let nome = pasta.to_string_lossy().to_string();
        let arq1 = pasta
            .join("outgoing_900000001_20261217120001000_display0_vp9.mp4")
            .to_string_lossy()
            .to_string();
        let arq2 = pasta
            .join("outgoing_900000001_20261217120002000_display0_vp9.mp4")
            .to_string_lossy()
            .to_string();
        // `proxima_em = i64::MAX - 10` impede a thread da fila de outros testes de mexer aqui.
        let prazo_teste = i64::MAX - 10;
        alterar_fila(|l| {
            for (parte, arq) in [(1, arq1.clone()), (2, arq2.clone())] {
                fila_gravacao::adicionar(
                    l,
                    fila_gravacao::Pendente {
                        pasta: nome.clone(),
                        arquivo: arq,
                        parte,
                        rustdesk_id: "900000001".to_owned(),
                        inicio: 1_795_600_460,
                        sessao: None,
                        tentativas: 0,
                        proxima_em: prazo_teste,
                        criado_em: 1_795_600_460,
                    },
                );
            }
        })
        .unwrap();

        let resposta = |status: u16, corpo: &str| Resposta {
            status,
            corpo: corpo.to_owned(),
            cabecalhos: Vec::new(),
        };
        let mut sessao_vista_na_p2: Option<Option<String>> = None;
        rodada_da_fila_para(Some(&nome), || prazo_teste + 5, |p| {
            if p.parte == 1 {
                enviar_pendente(
                    p,
                    10,
                    |_| Some(SESSAO_1.to_owned()),
                    |_| Ok(resposta(200, r#"{"gravada":true,"parte":1}"#)),
                )
            } else {
                sessao_vista_na_p2 = Some(p.sessao.clone());
                // Simula adiamento temporário na parte 2: a sessão propagada não pode sumir.
                let mut adiado = p;
                adiado.proxima_em = i64::MAX;
                Passo::Ficar(adiado)
            }
        });

        assert_eq!(sessao_vista_na_p2, Some(Some(SESSAO_1.to_owned())));
        let restantes: Vec<_> = ler_fila().into_iter().filter(|p| p.pasta == nome).collect();
        assert_eq!(restantes.len(), 1);
        assert_eq!(restantes[0].parte, 2);
        assert_eq!(restantes[0].sessao.as_deref(), Some(SESSAO_1));
        alterar_fila(|l| l.retain(|p| p.pasta != nome)).unwrap();
    }

    /// Arquivos `.mp4` vazios (0 bytes) são ignorados e pastas com mais de `MAX_PARTES`
    /// trechos enfileiram apenas os primeiros `MAX_PARTES` em ordem cronológica.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[test]
    fn escolher_arquivo_ignora_vazios_e_limita_max_partes() {
        let mut arquivos: Vec<(String, usize)> = vec![(
            "outgoing_900000001_20261217120000000_display0_vp9.mp4".to_owned(),
            0,
        )];
        for i in 1..=52 {
            arquivos.push((
                format!(
                    "outgoing_900000001_202612171200{:02}000_display0_vp9.mp4",
                    i
                ),
                10,
            ));
        }
        let refs: Vec<(&str, usize)> = arquivos.iter().map(|(n, s)| (n.as_str(), *s)).collect();
        let pasta = pasta_de_teste("vazio-e-limite", 1_795_600_480, &refs);
        let nome = pasta.to_string_lossy().to_string();
        escolher_arquivo("900000001", &nome).unwrap();
        let itens: Vec<_> = ler_fila().into_iter().filter(|p| p.pasta == nome).collect();
        assert_eq!(itens.len(), fila_gravacao::MAX_PARTES as usize);
        assert!(itens[0].arquivo.ends_with("120001000_display0_vp9.mp4") && itens[0].parte == 1);
        assert!(itens[49].arquivo.ends_with("120050000_display0_vp9.mp4") && itens[49].parte == 50);
        alterar_fila(|l| l.retain(|p| p.pasta != nome)).unwrap();
    }

    /// No encerramento normal sem nenhum arquivo gerado (ex.: desconectou antes do 1º quadro),
    /// a entrada pré-registrada ao abrir o gravador sai da fila sem deixar lixo.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[test]
    fn encerramento_normal_sem_arquivo_limpa_pasta_pre_registrada() {
        let pasta = pasta_de_teste("vazia-fim", 1_795_600_500, &[]);
        let nome = pasta.to_string_lossy().to_string();
        let na_fila = || -> Vec<_> { ler_fila().into_iter().filter(|p| p.pasta == nome).collect() };

        let gravador: std::sync::Arc<std::sync::Mutex<Option<scrap::record::Recorder>>> =
            Default::default();
        registrar_gravador("900000001", &nome, &gravador);
        assert_eq!(na_fila().len(), 1);

        fechar_gravadores(&nome);
        enviar_gravacao_ao_fim("900000001".to_owned(), nome.clone());
        assert!(
            na_fila().is_empty(),
            "pasta vazia deve sair da fila no encerramento normal"
        );
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[test]
    fn gravacao_config_sessao_e_multipart() {
        assert_eq!(
            ler_config_da_gravacao(r#"{"gravar":true,"max_bytes":2147483648}"#),
            Some(ConfigDaGravacao {
                modo: ModoDaGravacao::Sempre,
                max_bytes: 2147483648
            })
        );
        // #51387: `modo` vence `gravar`; sem `modo` (core antigo) vale o `gravar`.
        assert_eq!(
            ler_config_da_gravacao(r#"{"modo":"tecnico","gravar":false,"max_bytes":5}"#),
            Some(ConfigDaGravacao {
                modo: ModoDaGravacao::Tecnico,
                max_bytes: 5
            })
        );
        assert_eq!(
            ler_config_da_gravacao(r#"{"modo":"desligado","gravar":false,"max_bytes":5}"#)
                .map(|c| c.grava()),
            Some(false)
        );
        assert_eq!(
            ler_config_da_gravacao(r#"{"modo":"sempre","gravar":true,"max_bytes":5}"#)
                .map(|c| c.modo),
            Some(ModoDaGravacao::Sempre)
        );
        assert_eq!(
            ler_config_da_gravacao(r#"{"gravar":false,"max_bytes":5}"#).map(|c| c.modo),
            Some(ModoDaGravacao::Desligado)
        );
        assert_eq!(
            ler_config_da_gravacao(r#"{"modo":"futuro","gravar":true}"#).map(|c| c.modo),
            Some(ModoDaGravacao::Sempre)
        );
        assert!(ler_config_da_gravacao(r#"{"modo":"tecnico"}"#)
            .unwrap()
            .grava());
        assert_eq!(ler_config_da_gravacao(r#"{"max_bytes":1}"#), None);
        assert_eq!(ler_config_da_gravacao("<html>"), None);

        let inicio = 1_795_600_000; // 2026-11-25T...Z
        let lista = format!(
            r#"[
              {{"id":"11111111-1111-4111-8111-111111111111","rustdesk_id":"900000001","iniciada_em":"{}"}},
              {{"id":"22222222-2222-4222-8222-222222222222","rustdesk_id":"900000001","iniciada_em":"{}"}},
              {{"id":"33333333-3333-4333-8333-333333333333","rustdesk_id":"900000002","iniciada_em":"{}"}},
              {{"id":"44444444-4444-4444-8444-444444444444","rustdesk_id":"900000001","iniciada_em":"{}"}},
              {{"id":"nao-e-uuid","rustdesk_id":"900000001","iniciada_em":"{}"}}
            ]"#,
            hbb_common::chrono::DateTime::from_timestamp(inicio - 10, 0).unwrap().to_rfc3339(),
            hbb_common::chrono::DateTime::from_timestamp(inicio - 3600, 0).unwrap().to_rfc3339(),
            hbb_common::chrono::DateTime::from_timestamp(inicio + 5, 0).unwrap().to_rfc3339(),
            hbb_common::chrono::DateTime::from_timestamp(inicio + 300, 0).unwrap().to_rfc3339(),
            hbb_common::chrono::DateTime::from_timestamp(inicio + 9, 0).unwrap().to_rfc3339(),
        );
        // a de 1 h antes e a de 5 min depois (reconexão) são de outras conexões; a de outro
        // computador e o id inválido não contam
        assert_eq!(
            escolher_sessao(&lista, "900000001", inicio).as_deref(),
            Some("11111111-1111-4111-8111-111111111111")
        );
        assert_eq!(escolher_sessao(&lista, "900000009", inicio), None);
        assert_eq!(escolher_sessao("{}", "900000001", inicio), None);

        // Sem teto para a frente, a gravação de uma sessão já enviada (fora da lista) ia para a
        // próxima do mesmo computador. Nos dois sentidos, só vale a até 2 min da conexão.
        let uma = |distancia: i64| {
            let lista = lista_com_uma_sessao(SESSAO_2, inicio + distancia);
            escolher_sessao(&lista, "900000001", inicio)
        };
        for longe in [-3600, -121, 121, 300, 3600, 5 * 24 * 3600] {
            assert_eq!(uma(longe), None, "sessão a {} s da gravação", longe);
        }
        for perto in [-120, -5, 0, 5, 120] {
            assert_eq!(uma(perto).as_deref(), Some(SESSAO_2), "a {} s", perto);
        }
        // pasta sem o início no nome (inicio = 0)
        let lista = lista_com_uma_sessao(SESSAO_2, inicio);
        assert_eq!(escolher_sessao(&lista, "900000001", 0), None);

        let (a, d) = moldura_multipart("xyz");
        assert!(a.starts_with("--xyz\r\n"));
        assert!(a.contains("name=\"file\""));
        assert!(a.ends_with("Content-Type: video/mp4\r\n\r\n"));
        assert_eq!(d, "\r\n--xyz--\r\n");
    }

    #[test]
    fn consentimento_so_com_o_id_da_empresa() {
        let a = "11111111-aaaa-4111-8111-111111111111";
        let b = "22222222-bbbb-4222-8222-222222222222";
        assert!(consentimento_vale("Y", a, a));
        // Sem id: o "sim" não abre a porta.
        assert!(!consentimento_vale("Y", "", ""));
        assert!(!consentimento_vale("Y", "", a));
        // Outra empresa, mesmo com o mesmo nome: o "sim" era do id de antes.
        assert!(!consentimento_vale("Y", a, b));
        // O nome no lugar do id não vale.
        assert!(!consentimento_vale("Y", "Acme Ltda", a));
        assert!(!consentimento_vale("N", a, a));
        assert!(!consentimento_vale("", a, a));
    }

    #[test]
    fn token_no_cofre_e_impressao_no_cache() {
        let t = format!("irm_{}", "A".repeat(43));
        assert_eq!(token_na_config(MARCA_DO_COFRE), OndeEsta::NoCofre);
        assert_eq!(token_na_config(&t), OndeEsta::EmTexto);
        assert_eq!(token_na_config(""), OndeEsta::Outro);
        assert_eq!(token_na_config("eyJ.outro"), OndeEsta::Outro);
        let impressao = token_para_o_cache(&t);
        assert!(impressao.starts_with("sha256:") && !impressao.contains(&t));
        assert!(cache_do_token(&impressao, &t));
        assert!(cache_do_token(&t, &t));
        assert!(!cache_do_token(&impressao, &format!("irm_{}", "B".repeat(43))));
        assert!(!cache_do_token("", ""));
        assert!(eh_a_chave_do_token("access_token"));
        let cache = cache_sem_token(json!({"access_token": t, "ab_entries": []}).to_string());
        assert!(!cache.contains(&t) && cache.contains("sha256:"));
        assert_eq!(cache_sem_token("nao json".to_owned()), "nao json");
        assert!(!eh_a_chave_do_token("user_info"));
        // Resultado do cofre decide se o aviso de cofre indisponível liga.
        assert_eq!(destino_do_token(&t, true), (MARCA_DO_COFRE.to_owned(), false));
        assert_eq!(destino_do_token(&t, false), (t.clone(), true));
        // IPC Wayland aceita exclusivamente a chave do Wayland.
        #[cfg(not(target_os = "ios"))]
        {
            assert!(crate::ipc::eh_chave_wayland_permitida("wayland-restore-token"));
            assert!(!crate::ipc::eh_chave_wayland_permitida("access_token"));
            assert!(!crate::ipc::eh_chave_wayland_permitida("infinity-segredo"));
        }
    }

    #[test]
    fn troca_de_empresa_sinaliza_desconexao_e_salva_normal_nao() {
        let mut opcoes_normais = std::collections::HashMap::new();
        assert!(!preservar_opcoes_do_servico(&mut opcoes_normais));

        let nova_chave = format!("irk_{}", "Z".repeat(43));
        let mut opcoes_troca = std::collections::HashMap::new();
        opcoes_troca.insert(OPCAO_TROCA_DE_CHAVE.to_owned(), nova_chave.clone());
        assert!(preservar_opcoes_do_servico(&mut opcoes_troca));
        assert_eq!(
            opcoes_troca.get(OPCAO_CHAVE).map(String::as_str),
            Some(nova_chave.as_str())
        );
        assert!(!opcoes_troca.contains_key(OPCAO_SEGREDO));
        assert!(!opcoes_troca.contains_key(OPCAO_SEM_NINGUEM));
        assert!(!opcoes_troca.contains_key(OPCAO_SEM_NINGUEM_EMPRESA_ID));

        // Reenvio da mesma chave sem vínculo prévio não desconecta sessões.
        assert!(!troca_de_chave_exige_desconexao(false, false));
        assert!(troca_de_chave_exige_desconexao(true, false));
        assert!(troca_de_chave_exige_desconexao(false, true));
    }

    #[test]
    fn sysinfo_detecta_troca_de_empresa_e_ignora_primeiro_vinculo() {
        let a = "11111111-aaaa-4111-8111-111111111111";
        let b = "22222222-bbbb-4222-8222-222222222222";
        // Primeiro vínculo sem empresa anterior não derruba conexões.
        assert!(!sysinfo_trocou_empresa(true, false, false, "", Some(a)));
        assert!(!sysinfo_trocou_empresa(true, true, false, "", Some(a)));
        // Mesma empresa não derruba.
        assert!(!sysinfo_trocou_empresa(true, true, true, a, Some(a)));
        // Empresa diferente derruba.
        assert!(sysinfo_trocou_empresa(true, true, true, a, Some(b)));
        assert!(sysinfo_trocou_empresa(true, false, true, a, Some(b)));
        // Convite aceito em máquina já pareada sem id anterior ou sem id retornado derruba.
        assert!(sysinfo_trocou_empresa(true, true, true, "", Some(b)));
        assert!(sysinfo_trocou_empresa(true, true, true, a, None));
        assert!(sysinfo_trocou_empresa(true, true, true, "", None));
        // Convite recusado sem troca de id não derruba.
        assert!(!sysinfo_trocou_empresa(false, true, true, a, None));
    }

    #[test]
    fn id_da_empresa_so_uuid() {
        assert_eq!(
            id_de_empresa(" 11111111-AAAA-4111-8111-111111111111 ").as_deref(),
            Some("11111111-aaaa-4111-8111-111111111111")
        );
        assert_eq!(id_de_empresa("Acme Ltda"), None);
        assert_eq!(id_de_empresa(""), None);
        assert_eq!(id_de_empresa("------------------------------------"), None);
    }

    #[test]
    fn nome_da_empresa_decodificado_e_limpo() {
        assert_eq!(nome_de_empresa("Acme%20Ltda"), "Acme Ltda");
        assert_eq!(nome_de_empresa("Jo%C3%A3o%0A%0Dx"), "Joãox");
        // U+202E (inverte a direção) e U+200B (espaço de largura zero) saem.
        assert_eq!(nome_de_empresa("Acme%E2%80%AE%E2%80%8BLtda"), "AcmeLtda");
        assert_eq!(nome_de_empresa("%"), "%");
        assert_eq!(nome_de_empresa("a%2"), "a%2");
        assert_eq!(nome_de_empresa("%aé"), "%aé");
    }

    #[test]
    fn ids_e_pedidos() {
        assert!(id_do_computador_valido("142098166"));
        assert!(!id_do_computador_valido("12345"));
        assert!(!id_do_computador_valido("12a456789"));
        assert!(uuid_valido("3f0c0000-0000-4000-8000-000000000000"));
        assert!(!uuid_valido("3f0c"));
    }

    #[test]
    fn convite_no_formato() {
        let c = format!("ric_{}", "A".repeat(43));
        assert!(token_valido(&c, PREFIXO_CONVITE));
        assert!(!token_valido(&c, PREFIXO_SEGREDO));
        assert!(!token_valido(
            &format!("ric_{}", "A".repeat(42)),
            PREFIXO_CONVITE
        ));
    }

    #[test]
    fn cabecalho_simples_em_pares() {
        assert_eq!(
            cabecalho_simples("x-infinity-segredo: ird_x"),
            vec![("x-infinity-segredo".to_owned(), "ird_x".to_owned())]
        );
        assert!(cabecalho_simples("").is_empty());
    }

    #[test]
    fn erro_sanitizado_aceita_so_codigo_limpo() {
        assert_eq!(erro_sanitizado("  Chave-Invalida\r\n"), "chave-invalida");
        assert_eq!(erro_sanitizado("dispositivo-ja-cadastrado!@#"), "dispositivo-ja-cadastrado");
        assert_eq!(erro_sanitizado(&"a".repeat(60)).len(), 40);
        assert_eq!(erro_sanitizado(""), "");
    }

    #[test]
    fn espera_backoff_chave_respeita_degraus() {
        assert_eq!(espera_sysinfo_chave_segs(0), 5);
        assert_eq!(espera_sysinfo_chave_segs(1), 5);
        assert_eq!(espera_sysinfo_chave_segs(2), 15);
        assert_eq!(espera_sysinfo_chave_segs(3), 30);
        assert_eq!(espera_sysinfo_chave_segs(4), 120);
        assert_eq!(espera_sysinfo_chave_segs(99), 120);
    }

    #[test]
    fn classificar_erro_sysinfo_cobre_pareado_e_nao_pareado() {
        // 5xx com chave e sem segredo registra; já pareado não polui UI com falha transitória
        assert_eq!(
            classificar_erro_sysinfo(502, None, true, false, false),
            (Some("erro-servidor".to_owned()), true)
        );
        assert_eq!(
            classificar_erro_sysinfo(502, None, true, false, true),
            (Some("erro-servidor".to_owned()), false)
        );
        // Cabeçalho explícito segredo-invalido em PC já pareado deve ser registrado
        assert_eq!(
            classificar_erro_sysinfo(200, Some("segredo-invalido"), false, false, true),
            (Some("segredo-invalido".to_owned()), true)
        );
        // Chave inválida ao parear
        assert_eq!(
            classificar_erro_sysinfo(200, Some("chave-invalida"), true, false, false),
            (Some("chave-invalida".to_owned()), true)
        );
        // 200 SEM_EMPRESA sem chave/convite em máquina nova não grava erro
        assert_eq!(
            classificar_erro_sysinfo(200, None, false, false, false),
            (None, false)
        );
        // 200 SEM_EMPRESA com chave grava sem-empresa
        assert_eq!(
            classificar_erro_sysinfo(200, None, true, false, false),
            (Some("sem-empresa".to_owned()), true)
        );
        // 400 sem cabeçalho com convite grava erro-servidor
        assert_eq!(
            classificar_erro_sysinfo(400, None, false, true, false),
            (Some("erro-servidor".to_owned()), true)
        );
    }
}

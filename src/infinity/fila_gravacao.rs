//! Fila local das gravações que ainda não subiram ao Infinity (#51388).
//!
//! Se o programa fecha, o PC desliga ou a rede cai antes do envio do fim da sessão, a
//! gravação fica nesta fila (um JSON no diretório de config do programa) e é reenviada ao
//! abrir o programa e ao fim de cada sessão, com espera crescente entre as tentativas. O
//! arquivo local só sai depois do 2xx (ou do 409 do mesmo arquivo); recusa definitiva do
//! core tira da fila e deixa o arquivo na pasta. O core aceita até 7 dias depois da sessão.
//!
//! Aqui só a regra (sem rede nem disco), para os testes de unidade.

use serde_derive::{Deserialize, Serialize};
use serde_json::Value;

/// O core aceita a gravação até 7 dias depois da sessão; um dia de folga para o relógio e
/// para a sessão que ainda não foi achada. Depois disso a fila desiste (o arquivo fica).
pub const DESISTE_APOS_SEG: i64 = 8 * 24 * 60 * 60;

/// Espera depois de cada falha passageira: 1 min, 5 min, 15 min, 1 h, 3 h e então 6 h.
const ESPERAS_SEG: [i64; 6] = [60, 5 * 60, 15 * 60, 60 * 60, 3 * 60 * 60, 6 * 60 * 60];

/// Máximo de trechos (partes) aceitos em uma mesma sessão.
pub const MAX_PARTES: u32 = 50;

fn parte_padrao() -> u32 {
    1
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Pendente {
    /// Pasta da conexão (`<vídeos>/Infinity/<id>-<início>`).
    pub pasta: String,
    /// O arquivo MP4 que sobe. Igual a `pasta`: pasta ainda aguardando seleção dos arquivos.
    pub arquivo: String,
    pub rustdesk_id: String,
    /// Início da conexão (segundos, do nome da pasta), para achar a sessão do Infinity.
    pub inicio: i64,
    /// Número da parte dentro da sessão (1, 2, 3...). Filas antigas sem o campo leem 1.
    #[serde(default = "parte_padrao")]
    pub parte: u32,
    /// A sessão do Infinity, quando já achada. Vai ao disco antes do envio.
    #[serde(default)]
    pub sessao: Option<String>,
    #[serde(default)]
    pub tentativas: u32,
    /// Não tenta antes disto (segundos).
    #[serde(default)]
    pub proxima_em: i64,
    pub criado_em: i64,
}

impl Pendente {
    pub fn so_a_pasta(&self) -> bool {
        self.arquivo == self.pasta
    }
}

/// O que fazer com a resposta do `POST /api/sessoes/:id/gravacao`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Desfecho {
    /// 2xx: apaga o arquivo e tira da fila.
    Enviada,
    /// 409 com o mesmo tamanho: o envio anterior chegou e a resposta se perdeu; apaga e tira.
    JaEnviadaEstaMesma,
    /// 409 de outro arquivo: tira da fila, o arquivo fica na pasta.
    JaEnviadaOutra,
    /// Recusa definitiva (4xx que não é 401/408/429): tira da fila, o arquivo fica na pasta.
    Recusada,
    /// Rede, 401, 408, 429, 5xx: tenta de novo mais tarde. O 401 é do token (login
    /// vencido ou trocado), não da gravação: com o técnico logado de novo ela sobe.
    TentarDepois,
}

pub fn classificar(status: u16, corpo: &str, tamanho_local: u64) -> Desfecho {
    classificar_parte(status, corpo, tamanho_local, 1)
}

/// Classifica a resposta de `POST /api/sessoes/:id/gravacao` para uma parte específica.
/// Para partes 2+, só confirma `JaEnviadaEstaMesma` (apagando o arquivo local) quando o
/// servidor confirmar explicitamente o mesmo número de `parte` e o mesmo `bytes` — evita
/// apagar um segundo trecho se um servidor antigo devolver 409 sem suporte a múltiplas partes.
pub fn classificar_parte(
    status: u16,
    corpo: &str,
    tamanho_local: u64,
    parte_local: u32,
) -> Desfecho {
    match status {
        200..=299 => Desfecho::Enviada,
        409 => {
            let json = serde_json::from_str::<Value>(corpo).ok();
            let bytes = json.as_ref().and_then(|v| v["bytes"].as_u64());
            let parte_servidor = json.as_ref().and_then(|v| v["parte"].as_u64());
            let mesma_parte = if parte_local <= 1 {
                parte_servidor.is_none() || parte_servidor == Some(1)
            } else {
                parte_servidor == Some(parte_local as u64)
            };
            if mesma_parte && bytes == Some(tamanho_local) {
                Desfecho::JaEnviadaEstaMesma
            } else {
                Desfecho::JaEnviadaOutra
            }
        }
        401 | 408 | 429 => Desfecho::TentarDepois,
        400..=499 => Desfecho::Recusada,
        _ => Desfecho::TentarDepois,
    }
}

/// Segundos até a próxima tentativa depois de `tentativas` falhas (1 = a primeira).
pub fn espera_apos(tentativas: u32) -> i64 {
    let i = (tentativas.max(1) as usize - 1).min(ESPERAS_SEG.len() - 1);
    ESPERAS_SEG[i]
}

/// Falha passageira: conta a tentativa e marca a próxima.
pub fn adiar(p: &mut Pendente, agora: i64) {
    p.tentativas = p.tentativas.saturating_add(1);
    p.proxima_em = agora + espera_apos(p.tentativas);
}

pub fn vencida(p: &Pendente, agora: i64) -> bool {
    agora - p.criado_em > DESISTE_APOS_SEG
}

pub fn na_hora(p: &Pendente, agora: i64) -> bool {
    p.proxima_em <= agora
}

/// Fila ilegível (arquivo corrompido) vira fila vazia: as gravações continuam na pasta.
pub fn ler(texto: &str) -> Vec<Pendente> {
    serde_json::from_str(texto).unwrap_or_default()
}

pub fn escrever(fila: &[Pendente]) -> String {
    serde_json::to_string_pretty(fila).unwrap_or_else(|_| "[]".to_owned())
}

/// Entra na fila; o mesmo arquivo não entra duas vezes.
pub fn adicionar(fila: &mut Vec<Pendente>, novo: Pendente) {
    if !fila.iter().any(|p| p.arquivo == novo.arquivo) {
        fila.push(novo);
    }
}

/// Registra (ou atualiza o prazo de espera de) uma entrada só-da-pasta, mantendo `criado_em`
/// original quando ela já foi registrada ao abrir o 1º gravador. Se já existir qualquer
/// entrada promovida para a mesma `pasta`, não reinsere duplicata.
pub fn registrar_ou_atualizar_pasta(fila: &mut Vec<Pendente>, novo: Pendente) {
    if let Some(existente) = fila.iter_mut().find(|p| p.so_a_pasta() && p.pasta == novo.pasta) {
        existente.proxima_em = novo.proxima_em;
        return;
    }
    if fila.iter().any(|p| p.pasta == novo.pasta) {
        return;
    }
    adicionar(fila, novo);
}

/// A pasta registrada ao fim da conexão dá lugar ao arquivo escolhido nela, ou sai (`None`:
/// não havia MP4 pronto). O prazo da fila continua contando do registro.
pub fn trocar_pasta(fila: &mut Vec<Pendente>, pasta: &str, escolhido: Option<Pendente>) {
    trocar_pasta_por_partes(fila, pasta, escolhido.into_iter().collect());
}

/// Substitui a entrada só-da-pasta por todos os trechos MP4 prontos dela, preservando
/// o `criado_em` original do registro. Lista vazia apenas remove a entrada da pasta.
pub fn trocar_pasta_por_partes(fila: &mut Vec<Pendente>, pasta: &str, partes: Vec<Pendente>) {
    let registrada = fila.iter().position(|p| p.so_a_pasta() && p.pasta == pasta);
    let registrada = registrada.map(|i| fila.remove(i));
    for mut novo in partes {
        if let Some(ref r) = registrada {
            novo.criado_em = r.criado_em;
        }
        adicionar(fila, novo);
    }
}

/// Grava a sessão encontrada no item `arquivo` e propaga para todas as outras partes da mesma
/// `pasta` que ainda estão sem sessão, evitando buscas redundantes e perda de correlação.
pub fn propagar_sessao_da_pasta(
    fila: &mut [Pendente],
    pasta: &str,
    arquivo: &str,
    sessao: &str,
) -> bool {
    let mut encontrou_alvo = false;
    for item in fila.iter_mut() {
        if item.arquivo == arquivo {
            item.sessao = Some(sessao.to_owned());
            encontrou_alvo = true;
        } else if item.pasta == pasta && item.sessao.is_none() {
            item.sessao = Some(sessao.to_owned());
        }
    }
    encontrou_alvo
}

/// Quando vale acordar de novo (a menor `proxima_em`), se sobrou alguém.
pub fn proxima_vez(fila: &[Pendente]) -> Option<i64> {
    fila.iter().map(|p| p.proxima_em).min()
}

#[cfg(test)]
mod test {
    use super::*;

    fn pendente(arquivo: &str) -> Pendente {
        Pendente {
            pasta: "/v/Infinity/900000001-1795600000".to_owned(),
            arquivo: arquivo.to_owned(),
            rustdesk_id: "900000001".to_owned(),
            inicio: 1_795_600_000,
            parte: 1,
            sessao: None,
            tentativas: 0,
            proxima_em: 0,
            criado_em: 1_795_600_000,
        }
    }

    #[test]
    fn classifica_a_resposta_do_core() {
        assert_eq!(classificar(200, "{}", 10), Desfecho::Enviada);
        assert_eq!(classificar(201, "", 10), Desfecho::Enviada);
        assert_eq!(
            classificar(
                409,
                r#"{"error":"já","codigo":"ja-enviada","bytes":10}"#,
                10
            ),
            Desfecho::JaEnviadaEstaMesma
        );
        assert_eq!(
            classificar(
                409,
                r#"{"error":"já","codigo":"ja-enviada","bytes":11}"#,
                10
            ),
            Desfecho::JaEnviadaOutra
        );
        assert_eq!(
            classificar(409, r#"{"error":"já"}"#, 10),
            Desfecho::JaEnviadaOutra
        );
        assert_eq!(classificar(409, "<html>", 10), Desfecho::JaEnviadaOutra);
        for s in [400, 403, 404, 410, 413] {
            assert_eq!(classificar(s, "{}", 10), Desfecho::Recusada, "status {}", s);
        }
        for s in [401, 408, 429, 500, 502, 503, 504, 302] {
            assert_eq!(
                classificar(s, "{}", 10),
                Desfecho::TentarDepois,
                "status {}",
                s
            );
        }
    }

    #[test]
    fn espera_cresce_e_para_em_6h() {
        assert_eq!(espera_apos(0), 60);
        assert_eq!(espera_apos(1), 60);
        assert_eq!(espera_apos(2), 300);
        assert_eq!(espera_apos(4), 3600);
        assert_eq!(espera_apos(6), 6 * 3600);
        assert_eq!(espera_apos(50), 6 * 3600);
        let mut p = pendente("a.mp4");
        adiar(&mut p, 1000);
        assert_eq!((p.tentativas, p.proxima_em), (1, 1060));
        adiar(&mut p, 2000);
        assert_eq!((p.tentativas, p.proxima_em), (2, 2300));
        assert!(!na_hora(&p, 2299));
        assert!(na_hora(&p, 2300));
    }

    #[test]
    fn desiste_depois_de_8_dias() {
        let p = pendente("a.mp4");
        assert!(!vencida(&p, p.criado_em + 7 * 24 * 3600));
        assert!(vencida(&p, p.criado_em + DESISTE_APOS_SEG + 1));
    }

    #[test]
    fn fila_vai_e_volta_do_disco_sem_duplicar() {
        let mut fila = Vec::new();
        adicionar(&mut fila, pendente("a.mp4"));
        adicionar(&mut fila, pendente("a.mp4"));
        let mut b = pendente("b.mp4");
        b.sessao = Some("11111111-1111-4111-8111-111111111111".to_owned());
        b.proxima_em = 50;
        adicionar(&mut fila, b);
        assert_eq!(fila.len(), 2);
        assert_eq!(ler(&escrever(&fila)), fila);
        assert_eq!(proxima_vez(&fila), Some(0));
        assert_eq!(proxima_vez(&[]), None);
        // arquivo corrompido ou de versão sem os campos novos
        assert!(ler("{oops").is_empty());
        let antigo = r#"[{"pasta":"p","arquivo":"a","rustdesk_id":"1","inicio":1,"criado_em":1}]"#;
        let lido = ler(antigo);
        assert_eq!(lido[0].tentativas, 0);
        assert_eq!(lido[0].parte, 1);
    }

    #[test]
    fn classifica_partes_e_protege_contra_servidor_antigo() {
        // Parte 1 aceita 409 sem campo parte (servidor antigo) ou com parte=1.
        assert_eq!(
            classificar_parte(409, r#"{"codigo":"ja-enviada","bytes":10}"#, 10, 1),
            Desfecho::JaEnviadaEstaMesma
        );
        assert_eq!(
            classificar_parte(409, r#"{"codigo":"ja-enviada","parte":1,"bytes":10}"#, 10, 1),
            Desfecho::JaEnviadaEstaMesma
        );
        // Parte 2 exige parte=2 explícito no 409; sem parte (servidor antigo) não apaga o arquivo.
        assert_eq!(
            classificar_parte(409, r#"{"codigo":"ja-enviada","bytes":10}"#, 10, 2),
            Desfecho::JaEnviadaOutra
        );
        assert_eq!(
            classificar_parte(409, r#"{"codigo":"ja-enviada","parte":1,"bytes":10}"#, 10, 2),
            Desfecho::JaEnviadaOutra
        );
        assert_eq!(
            classificar_parte(409, r#"{"codigo":"ja-enviada","parte":2,"bytes":10}"#, 10, 2),
            Desfecho::JaEnviadaEstaMesma
        );
    }

    #[test]
    fn trocar_pasta_por_partes_e_propagar_sessao() {
        let pasta = "/v/Infinity/900000001-1795600000";
        let mut reg = pendente(pasta);
        reg.criado_em = 123;
        let mut fila = vec![reg];

        let mut p1 = pendente("t1.mp4");
        p1.parte = 1;
        p1.criado_em = 999;
        let mut p2 = pendente("t2.mp4");
        p2.parte = 2;
        p2.criado_em = 999;
        trocar_pasta_por_partes(&mut fila, pasta, vec![p1, p2]);
        assert_eq!(fila.len(), 2);
        assert_eq!((fila[0].parte, fila[0].criado_em), (1, 123));
        assert_eq!((fila[1].parte, fila[1].criado_em), (2, 123));

        let mut outra = pendente("outra.mp4");
        outra.pasta = "/v/Infinity/900000001-1795600999".to_owned();
        fila.push(outra);

        assert!(propagar_sessao_da_pasta(&mut fila, pasta, "t1.mp4", "sess-1"));
        assert_eq!(fila[0].sessao.as_deref(), Some("sess-1"));
        assert_eq!(fila[1].sessao.as_deref(), Some("sess-1"));
        assert_eq!(fila[2].sessao, None);
    }

    #[test]
    fn registrar_ou_atualizar_pasta_preserva_criado_em_e_atualiza_prazo() {
        let mut fila = Vec::new();
        let mut ativa = pendente("/v/Infinity/900000001-1795600000");
        ativa.criado_em = 100;
        ativa.proxima_em = 0;
        adicionar(&mut fila, ativa);

        let mut fim = pendente("/v/Infinity/900000001-1795600000");
        fim.criado_em = 500;
        fim.proxima_em = 550;
        registrar_ou_atualizar_pasta(&mut fila, fim);

        assert_eq!(fila.len(), 1);
        assert_eq!(fila[0].criado_em, 100);
        assert_eq!(fila[0].proxima_em, 550);
    }
}

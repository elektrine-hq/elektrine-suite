use crate::EnclaveError;
use elektrine_core::{LocalSearchScope, build_local_fts5_omnibar_query};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreparedOmnibarQueryDto {
    pub sql: String,
    pub fts_match_expr: String,
    pub scope_param: Option<String>,
    pub limit: u32,
}

pub fn parse_search_scope(s: &str) -> Result<LocalSearchScope, EnclaveError> {
    match s.trim().to_ascii_lowercase().as_str() {
        "all" => Ok(LocalSearchScope::All),
        "mail" => Ok(LocalSearchScope::Mail),
        "chat" => Ok(LocalSearchScope::Chat),
        "engram" => Ok(LocalSearchScope::Engram),
        "soma" => Ok(LocalSearchScope::Soma),
        "ap" | "activitypub" => Ok(LocalSearchScope::ActivityPub),
        other => Err(EnclaveError::InvalidPayload(format!(
            "Unsupported search scope: '{other}'. Expected all, mail, chat, engram, soma, or ap."
        ))),
    }
}

pub fn build_fts5_query(
    query: &str,
    scope: &str,
    limit: Option<u32>,
) -> Result<PreparedOmnibarQueryDto, EnclaveError> {
    let resolved_scope = parse_search_scope(scope)?;
    let lim = limit.unwrap_or(50);
    let prepared =
        build_local_fts5_omnibar_query(query, resolved_scope, lim).map_err(EnclaveError::from)?;

    Ok(PreparedOmnibarQueryDto {
        sql: prepared.sql,
        fts_match_expr: prepared.fts_match_expr,
        scope_param: prepared.scope_param.map(|s| s.to_string()),
        limit: prepared.limit,
    })
}

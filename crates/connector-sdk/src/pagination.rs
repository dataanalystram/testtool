//! Pagination styles seen in the vendor docs, with loop protection.
//!
//! * cursor: HubSpot `paging.next.after` (<https://developers.hubspot.com/docs/api-reference/crm-objects-v3/basic/get-crm-v3-objects-objectType>)
//! * next URL: Salesforce `nextRecordsUrl` (<https://developer.salesforce.com/docs/atlas.en-us.api_rest.meta/api_rest/resources_query.htm>),
//!   Skilljar `next` (<https://api.skilljar.com/docs/>)
//! * offset/limit: Gainsight Read API (<https://support.gainsight.com/docs/company-api-documentation>)
//! * keyset (cursor over a sort key): PostgreSQL connector.

use std::collections::HashSet;
use std::future::Future;

use serde::{Deserialize, Serialize};

use crate::ConnectorError;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum PageToken {
    Cursor(String),
    Offset(u64),
    PageNumber(u64),
    NextUrl(String),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub next: Option<PageToken>,
}

impl<T> Page<T> {
    pub fn last(items: Vec<T>) -> Self {
        Self { items, next: None }
    }
}

/// Next offset for offset/limit APIs: stop on a short page.
pub fn next_offset(offset: u64, limit: u64, returned: usize) -> Option<PageToken> {
    let returned = returned as u64;
    if returned == 0 || returned < limit { None } else { Some(PageToken::Offset(offset + returned)) }
}

/// Detects vendors (or bugs) that hand back a token already seen, and caps the page count.
#[derive(Debug)]
pub struct PageGuard {
    seen: HashSet<PageToken>,
    pages: u64,
    max_pages: u64,
}

impl PageGuard {
    pub fn new(max_pages: u64) -> Self {
        Self { seen: HashSet::new(), pages: 0, max_pages: max_pages.max(1) }
    }

    /// Record one fetched page and its `next` token. `Ok(true)` = fetch the next page.
    pub fn advance(&mut self, next: Option<&PageToken>) -> Result<bool, ConnectorError> {
        self.pages += 1;
        let Some(tok) = next else { return Ok(false) };
        if !self.seen.insert(tok.clone()) {
            return Err(ConnectorError::Pagination("vendor returned a page token that was already used (loop)".into()));
        }
        if self.pages >= self.max_pages {
            return Err(ConnectorError::Pagination(format!("page limit {} reached", self.max_pages)));
        }
        Ok(true)
    }

    pub fn pages(&self) -> u64 {
        self.pages
    }
}

/// Fetch every page starting from `start`.
pub async fn collect_all<T, F, Fut>(start: Option<PageToken>, max_pages: u64, mut fetch: F) -> Result<Vec<T>, ConnectorError>
where
    F: FnMut(Option<PageToken>) -> Fut,
    Fut: Future<Output = Result<Page<T>, ConnectorError>>,
{
    let mut guard = PageGuard::new(max_pages);
    let mut out = Vec::new();
    let mut token = start;
    loop {
        let page = fetch(token.take()).await?;
        out.extend(page.items);
        if !guard.advance(page.next.as_ref())? {
            return Ok(out);
        }
        token = page.next;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_page_ends_offset_pagination() {
        assert_eq!(next_offset(0, 100, 100), Some(PageToken::Offset(100)));
        assert_eq!(next_offset(100, 100, 37), None);
        assert_eq!(next_offset(0, 100, 0), None);
    }

    #[test]
    fn repeated_token_is_a_loop() {
        let mut g = PageGuard::new(100);
        let t = PageToken::Cursor("abc".into());
        assert!(g.advance(Some(&t)).unwrap());
        assert!(matches!(g.advance(Some(&t)), Err(ConnectorError::Pagination(_))));
    }
}

//! テンプレート中の `{{ serk://<vault>/<item>/<field> }}` を値に置き換える。
//!
//! 中身が `serk://` で始まらない `{{ ... }}`（ほかのテンプレート言語の記法）はそのまま残す。

use zeroize::Zeroizing;

use crate::resolver::{ResolveError, SecretResolver};
use crate::uri::{SCHEME, SecretRef, UriError};

#[derive(Debug, thiserror::Error)]
pub enum InjectError {
    #[error("{line} 行目の参照が `}}}}` で閉じていません")]
    Unclosed { line: usize },
    #[error("{line} 行目: {source}")]
    Reference {
        line: usize,
        #[source]
        source: UriError,
    },
    #[error("参照先がありません: {0}")]
    Missing(SecretRef),
    #[error(transparent)]
    Resolve(#[from] ResolveError),
}

/// 展開した文字列を返す。1 つでも解決できない参照があれば失敗する。
pub fn inject(
    template: &str,
    resolver: &dyn SecretResolver,
) -> Result<Zeroizing<String>, InjectError> {
    // (置き換える範囲の始まり, 終わり, 値)
    let mut replacements: Vec<(usize, usize, Zeroizing<String>)> = Vec::new();
    let mut from = 0;
    while let Some(found) = template[from..].find("{{") {
        let start = from + found;
        let body = template[start + 2..].trim_start_matches([' ', '\t']);
        if !body.starts_with(SCHEME) {
            // `{{{ serk://...` のような重なりを見落とさないよう、1 文字だけ進める。
            from = start + 1;
            continue;
        }
        let line = 1 + template[..start].matches('\n').count();
        let body_start = template.len() - body.len();
        let close = body.find("}}").ok_or(InjectError::Unclosed { line })?;
        let reference: SecretRef = body[..close]
            .trim_end_matches([' ', '\t'])
            .parse()
            .map_err(|source| InjectError::Reference { line, source })?;
        let value = resolver
            .resolve(&reference)?
            .ok_or(InjectError::Missing(reference))?;
        from = body_start + close + 2;
        replacements.push((start, from, value));
    }

    let capacity = template.len() + replacements.iter().map(|r| r.2.len()).sum::<usize>();
    let mut out = Zeroizing::new(String::with_capacity(capacity));
    let mut copied = 0;
    for (start, end, value) in &replacements {
        out.push_str(&template[copied..*start]);
        out.push_str(value);
        copied = *end;
    }
    out.push_str(&template[copied..]);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::MockResolver;

    fn resolver() -> MockResolver {
        MockResolver::new(&[
            ("serk://v/i/a", "SECRETVALUE-{{ serk://v/i/b }}"),
            ("serk://v/i/b", "B"),
        ])
    }

    #[test]
    fn expands_references_once() {
        let out = inject(
            "a={{ serk://v/i/a }}\nb={{serk://v/i/b}}{{ serk://v/i/b }}\n",
            &resolver(),
        )
        .unwrap();
        assert_eq!(out.as_str(), "a=SECRETVALUE-{{ serk://v/i/b }}\nb=BB\n");
    }

    #[test]
    fn leaves_other_braces_untouched() {
        let template = "${{ secrets.X }} {{ .Values }} { } {{ 日本語 }} {{";
        assert_eq!(inject(template, &resolver()).unwrap().as_str(), template);
        assert_eq!(
            inject("{{{ serk://v/i/b }}}", &resolver())
                .unwrap()
                .as_str(),
            "{B}"
        );
    }

    #[test]
    fn errors_do_not_leak_values() {
        for template in [
            "{{ serk://v/i/a }} {{ serk://v/i/none }}",
            "{{ serk://v/i/a }}\n{{ serk://v/i }}",
            "{{ serk://v/i/a }}\n{{ serk://v/i/b",
        ] {
            let err = inject(template, &resolver()).unwrap_err();
            let shown = format!("{err} {err:?}");
            assert!(!shown.contains("SECRETVALUE"), "{shown}");
        }
        let err = inject("x\n{{ serk://v/i/b", &resolver()).unwrap_err();
        assert_eq!(err.to_string(), "2 行目の参照が `}}` で閉じていません");
    }
}

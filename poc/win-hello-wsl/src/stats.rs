//! 往復レイテンシの集計。

use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LatencySummary {
    pub count: usize,
    pub min_us: f64,
    pub median_us: f64,
    pub max_us: f64,
}

/// 中央値・最小・最大を出す。標本が空なら `None`。
pub fn summarize(samples: &[Duration]) -> Option<LatencySummary> {
    if samples.is_empty() {
        return None;
    }
    let mut us: Vec<f64> = samples.iter().map(|d| d.as_secs_f64() * 1e6).collect();
    us.sort_by(f64::total_cmp);
    let n = us.len();
    let median = if n % 2 == 1 {
        us[n / 2]
    } else {
        (us[n / 2 - 1] + us[n / 2]) / 2.0
    };
    Some(LatencySummary {
        count: n,
        min_us: us[0],
        median_us: median,
        max_us: us[n - 1],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn us(v: &[u64]) -> Vec<Duration> {
        v.iter().map(|&x| Duration::from_micros(x)).collect()
    }

    #[test]
    fn empty_is_none() {
        assert!(summarize(&[]).is_none());
    }

    #[test]
    fn odd_count_median() {
        let s = summarize(&us(&[30, 10, 20])).unwrap();
        assert_eq!(
            (s.min_us, s.median_us, s.max_us, s.count),
            (10.0, 20.0, 30.0, 3)
        );
    }

    #[test]
    fn even_count_median_is_mean_of_middle() {
        let s = summarize(&us(&[40, 10, 20, 30])).unwrap();
        assert_eq!(s.median_us, 25.0);
    }
}

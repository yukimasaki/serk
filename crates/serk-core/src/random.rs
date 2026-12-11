/// `getrandom` を、x25519-dalek が受け取る RNG にする。`StaticSecret::random_from_rng` に渡すと、serk の側で
/// 名前の付いた一時的な配列（ゼロ化されない写し）を作らずに済む。ライブラリの中の一時的な変数と、値を返す
/// ときの move の写しは、Rust では防げない。RNG の trait はエラーを返せないので、失敗は印に
/// 残し、作ったあとに確かめる（失敗したら作った鍵は捨てる。ドロップでゼロ化される）。
#[derive(Default)]
pub(crate) struct OsRng {
    pub(crate) failed: bool,
}

impl rand_core::TryRng for OsRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> core::result::Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> core::result::Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> core::result::Result<(), Self::Error> {
        if getrandom::getrandom(dst).is_err() {
            self.failed = true;
            dst.fill(0);
        }
        Ok(())
    }
}

impl rand_core::TryCryptoRng for OsRng {}

/// X25519 の秘密鍵を乱数で生成する。失敗した場合は、ドロップ時に鍵をゼロ化して捨てる。
pub(crate) fn x25519_secret() -> crate::Result<x25519_dalek::StaticSecret> {
    let mut rng = OsRng::default();
    let secret = x25519_dalek::StaticSecret::random_from_rng(&mut rng);
    if rng.failed {
        return Err(crate::Error::Random);
    }
    Ok(secret)
}

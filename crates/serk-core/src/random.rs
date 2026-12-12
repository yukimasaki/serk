/// `getrandom` を、x25519-dalek が受け取る RNG にする。`StaticSecret::random_from_rng` に渡すと、serk の側で
/// 名前の付いた一時的な配列（ゼロ化されない写し）を作らずに済む。ライブラリの中の一時的な変数と、値を返す
/// ときの move の写しは、Rust では防げない。RNG の trait はエラーを返せないので、失敗は印に
/// 残し、作ったあとに確かめる（失敗したら作った鍵は捨てる。ドロップでゼロ化される）。
#[derive(Default)]
pub(crate) struct X25519KeySource<'a> {
    decoded_key: Option<&'a [u8; 32]>,
    pub(crate) failed: bool,
}

impl rand_core::TryRng for X25519KeySource<'_> {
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
        match self.decoded_key {
            Some(key) if dst.len() == key.len() => dst.copy_from_slice(key),
            Some(_) => {
                self.failed = true;
                dst.fill(0);
            }
            None if getrandom::getrandom(dst).is_err() => {
                self.failed = true;
                dst.fill(0);
            }
            None => {}
        }
        Ok(())
    }
}

impl rand_core::TryCryptoRng for X25519KeySource<'_> {}

/// X25519 の秘密鍵を乱数で生成する。失敗した場合は、ドロップ時に鍵をゼロ化して捨てる。
pub(crate) fn x25519_secret() -> crate::Result<x25519_dalek::StaticSecret> {
    let mut rng = X25519KeySource::default();
    let secret = x25519_dalek::StaticSecret::random_from_rng(&mut rng);
    if rng.failed {
        return Err(crate::Error::Random);
    }
    Ok(secret)
}

/// 認証済みの平文から、値渡し用の配列を作らず秘密鍵を復元する。
/// 乱数から作った鍵のバイト列を、x25519-dalek が用意する鍵用のバッファに直接写す。
pub(crate) fn open_x25519_secret(bytes: &[u8]) -> crate::Result<x25519_dalek::StaticSecret> {
    let key: &[u8; 32] = bytes.try_into().map_err(|_| crate::Error::Decryption)?;
    let mut source = X25519KeySource {
        decoded_key: Some(key),
        failed: false,
    };
    let secret = x25519_dalek::StaticSecret::random_from_rng(&mut source);
    if source.failed {
        return Err(crate::Error::Decryption);
    }
    Ok(secret)
}

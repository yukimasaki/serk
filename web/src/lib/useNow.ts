import { useEffect, useState } from "react";

/** 今の時刻（ミリ秒）。秒が替わるたびに更新する。 */
export function useNowEverySecond(): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    let timer: ReturnType<typeof setTimeout>;
    const schedule = () => {
      // 次の秒の境目の少しあとに起こす（setInterval のずれが積もらないように、毎回合わせ直す）
      timer = setTimeout(
        () => {
          setNow(Date.now());
          schedule();
        },
        1000 - (Date.now() % 1000) + 10,
      );
    };
    schedule();
    return () => clearTimeout(timer);
  }, []);
  return now;
}

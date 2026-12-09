import { useCallback, useSyncExternalStore } from "react";

/** メディアクエリに合っているか。matchMedia の無い環境（テストの jsdom）では `false`。 */
export function useMediaQuery(query: string): boolean {
  const subscribe = useCallback(
    (notify: () => void) => {
      const mq = globalThis.matchMedia?.(query);
      mq?.addEventListener("change", notify);
      return () => mq?.removeEventListener("change", notify);
    },
    [query],
  );
  return useSyncExternalStore(
    subscribe,
    () => globalThis.matchMedia?.(query).matches ?? false,
    () => false,
  );
}

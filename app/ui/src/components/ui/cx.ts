// Copied from K5 (Alakazam Labs), src/renderer/components/ui/cx.ts at tag v0.47.6
// (ec9795f80c), MIT License (app/NOTICE-K2.md). k5net's changes: none.
/** Join class fragments, dropping falsy values. The primitives layer's only helper. */
export function cx(...parts: Array<string | false | null | undefined>): string {
  return parts.filter(Boolean).join(' ')
}

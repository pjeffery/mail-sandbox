/**
 * HLP-274 production native API read switch.
 *
 * An explicit exact-release setting only permits the *attempt* to read the
 * native SQL projection; per-mailbox reads must still prove a current observer
 * lease and fully witnessed QRESYNC cursor/receipt for every folder.
 * Unobserved or stale folders fail closed; never fall back to SQL capture.
 */
const sha = /^[a-f0-9]{40}$/;

export function nativeProductionApiReadSelected(
  env: NodeJS.ProcessEnv = process.env,
  nodeMajor = process.versions.node.split(".")[0],
): boolean {
  const mode = env.HLP274_NATIVE_API_READ_MODE;
  if (mode === undefined || mode === "") return false;
  if (
    mode !== "VERIFIED_NATIVE_PROJECTION" ||
    env.NODE_ENV !== "production" ||
    env.GITHUB_ACTIONS === "true" ||
    !!env.HLP251_NATIVE_SANDBOX_MODE ||
    env.HLP274_RELEASE_TICKET !== "HLP-274" ||
    nodeMajor !== "24" ||
    !sha.test(env.HLP274_BUILT_SOURCE_SHA ?? "") ||
    env.HLP274_NATIVE_API_PINNED_SOURCE_SHA !== env.HLP274_BUILT_SOURCE_SHA
  )
    throw Error("HLP274_NATIVE_API_PRODUCTION_AUTHORITY_HOLD");
  return true;
}

/**
 * The production switch was separately validated above. Do not apply the
 * mutually exclusive test-only sandbox gate to it. A successful mode
 * selection still permits only a *witnessed* per-mailbox snapshot, never a
 * fallback to legacy SQL or a native mutation.
 */
export function assertNativeApiReadAdmission(
  active: boolean,
  productionSelected: boolean,
  env: NodeJS.ProcessEnv = process.env,
  nodeMajor = process.versions.node.split(".")[0],
): void {
  if (!active) return;
  if (productionSelected) {
    if (!nativeProductionApiReadSelected(env, nodeMajor))
      throw Error("HLP274_NATIVE_API_PRODUCTION_AUTHORITY_HOLD");
    return;
  }
  if (
    env.NODE_ENV !== "test" ||
    env.GITHUB_ACTIONS !== "true" ||
    env.HLP251_NATIVE_SANDBOX_MODE !== "isolated" ||
    env.HLP251_NATIVE_API_READ_CUTOVER !== "1" ||
    nodeMajor !== "24"
  )
    throw Error("HLP251_NATIVE_API_READ_AUTHORITY_DISABLED");
}

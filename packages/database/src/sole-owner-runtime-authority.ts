/** HLP-274 explicit sole-owner, synthetic-only runtime admission.
 * This is a bounded owner-held operational record, NOT independent signing.
 * Only the protected GitHub exact-source owner cutover route may authorise use.
 * Future independently signed release mode remains separate and mandatory
 * before non-synthetic mail, second operator, unattended or second writer host.
 */
const sha=/^[a-f0-9]{40}$/;
const uuid=/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/;
const nonce=/^[a-f0-9]{48}$/;
const ownerRef=/^github-(?:comment|run)-[1-9][0-9]*$/;
export type OwnerRuntimeRecord=Readonly<Record<string,unknown>>;
const COMMON=[
  "acceptanceRunId","deploymentScope","expiresAt","issuedAt","nonce",
  "operator","ownerDecisionRef","purpose","singleWriterHost",
  "sourceSha","syntheticOnly","tenantId",
];
export function verifySoleOwnerRuntimeRecord(
  bytes:Buffer,env:NodeJS.ProcessEnv,purpose:string,
  extra:readonly string[]=[],now=Date.now(),
):OwnerRuntimeRecord{
  if(process.versions.node.split(".")[0]!=="24")
    throw Error("HLP274_SOLE_OWNER_NODE24_REQUIRED");
  if(env.NODE_ENV!=="production"||env.GITHUB_ACTIONS==="true"||
     env.HLP251_NATIVE_SANDBOX_MODE)
    throw Error("HLP274_SOLE_OWNER_PRODUCTION_ENV_REQUIRED");
  if(env.HLP274_RELEASE_TICKET!=="HLP-274"||
     env.HLP274_RELEASE_APPROVAL_MODE!=="SOLE_OWNER_SYNTHETIC")
    throw Error("HLP274_SOLE_OWNER_EXPLICIT_MODE_REQUIRED");
  if(!sha.test(env.HLP274_BUILT_SOURCE_SHA??"")||
     !ownerRef.test(env.HLP274_OWNER_DECISION_REF??"")||
     !/^[1-9][0-9]*$/.test(env.HLP274_ACCEPTANCE_RUN??"")||
     !uuid.test(env.HLP274_APPROVED_SYNTHETIC_TENANT_ID??""))
    throw Error("HLP274_SOLE_OWNER_PINNED_SCOPE_REQUIRED");
  if(bytes.length<200||bytes.length>4096)
    throw Error("HLP274_SOLE_OWNER_RUNTIME_RECORD_SIZE_HOLD");
  let parsed:unknown;
  try{parsed=JSON.parse(bytes.toString("utf8"));}
  catch{throw Error("HLP274_SOLE_OWNER_RUNTIME_INVALID_JSON");}
  if(!parsed||typeof parsed!=="object"||Array.isArray(parsed))
    throw Error("HLP274_SOLE_OWNER_RUNTIME_INVALID_RECORD");
  const p=parsed as Record<string,unknown>;
  if(Object.keys(p).sort().join(",")!==[...COMMON,...extra].sort().join(",")||
     p.purpose!==purpose||
     p.sourceSha!==env.HLP274_BUILT_SOURCE_SHA||
     p.ownerDecisionRef!==env.HLP274_OWNER_DECISION_REF||
     p.acceptanceRunId!==Number(env.HLP274_ACCEPTANCE_RUN)||
     p.operator!=="pjeffery"||
     p.deploymentScope!=="SOLE_OWNER_SYNTHETIC"||
     p.syntheticOnly!==true||
     p.singleWriterHost!=="standalone"||
     p.tenantId!==env.HLP274_APPROVED_SYNTHETIC_TENANT_ID||
     !uuid.test(String(p.tenantId??""))||
     typeof p.nonce!=="string"||!nonce.test(p.nonce)||
     !Number.isSafeInteger(p.issuedAt)||!Number.isSafeInteger(p.expiresAt)||
     (p.issuedAt as number)>now||
     (p.issuedAt as number)<now-900000||
     (p.expiresAt as number)<=now||
     (p.expiresAt as number)>(p.issuedAt as number)+900000)
    throw Error("HLP274_SOLE_OWNER_RUNTIME_RECORD_SCOPE_OR_EXPIRY_HOLD");
  return Object.freeze(p);
}
export function verifySoleOwnerAuthAuthority(
  bytes:Buffer,env:NodeJS.ProcessEnv,now=Date.now(),
):Readonly<{sourceSha:string;tenantId:string;expiresAt:number}>{
  const p=verifySoleOwnerRuntimeRecord(
    bytes,env,"HLP274_SOLE_OWNER_SYNTHETIC_AUTH_V1",[],now);
  return Object.freeze({
    sourceSha:p.sourceSha as string,
    tenantId:p.tenantId as string,
    expiresAt:p.expiresAt as number,
  });
}

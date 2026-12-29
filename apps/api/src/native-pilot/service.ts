/** HLP-274: distinct private, read-only native IMAP API (NOT live Compose).
 * No account creation, delete, send, admin, SMTP, or preview routes.
 * A verified, opaque, single-Tenant grant is required before registering.
 */
import {
  sessionSecret,
} from "../client-context.js";
import Fastify,{LogController} from "fastify";
import cookie from "@fastify/cookie";
import rateLimit from "@fastify/rate-limit";
import {z} from "zod";
import type {Pool} from "pg";
import {digest} from "../../../../packages/shared/src/security.js";
import {
  requireVerifiedPilotTenant,
  type NativePilotReadGrant,
}
  from "../../../../packages/database/src/native-imap-pilot-read-grant.js";
import {
  readIsolatedNativeFolders,
  readIsolatedNativeMailboxPage,
  readIsolatedNativeMessage,
} from
  "../../../../packages/database/src/native-imap-cross-folder-read-model.js";

const id=z.uuid();
const query=z.object({
  q:z.string().max(200).default(""),
  subject:z.string().max(200).default(""),
  from:z.string().max(200).default(""),
  to:z.string().max(200).default(""),
  page:z.coerce.number().int().min(1).max(100000).default(1),
  limit:z.coerce.number().int().min(1).max(100).default(25),
  folder:z.string().min(1).max(128).optional(),
  messageId:z.string().max(1000).optional(),
});
export async function createPrivateNativePilot(
  pool:Pool,grant:NativePilotReadGrant,
){
  const tenantId=requireVerifiedPilotTenant(grant);
  const app=Fastify({
    logger:false,bodyLimit:16384,trustProxy:false,
    logController:new LogController({disableRequestLogging:true}),
  });
  await app.register(cookie);
  await app.register(rateLimit,{max:100,timeWindow:"1 minute"});
  app.addHook("onRequest",async(req,reply)=>{
    // Revalidate operator approval on EACH request; a running server
    // must stop serving reads as soon as the short grant expires.
    requireVerifiedPilotTenant(grant);
    reply.header("Cache-Control","no-store");
    reply.header("X-Content-Type-Options","nosniff");
    reply.header("Content-Security-Policy","default-src 'none'; frame-ancestors 'none'");
    if(req.method!=="GET")return reply.code(404).send({error:"Not found"});
  });
  const owner=async(cookieToken:string|undefined):Promise<string>=>{
    if(!cookieToken||cookieToken.length>512)
      throw Object.assign(Error("Unauthorized"),{statusCode:401});
    const r=await pool.query<{mailbox_id:string}>( 
      "SELECT s.mailbox_id FROM sessions s"+
      " JOIN accounts a ON a.id=s.mailbox_id"+
      " JOIN tenant_namespaces ns ON ns.id=a.namespace_id"+
      " WHERE s.token_hash=$1 AND s.expires_at>clock_timestamp()"+
      " AND a.namespace_id=$2::uuid AND a.disabled_at IS NULL"+
      " AND (a.expires_at IS NULL OR a.expires_at>clock_timestamp())"+
      " AND ns.disabled_at IS NULL AND ns.deletion_fenced_at IS NULL",
      [digest(cookieToken),tenantId]);
    if(r.rowCount!==1)throw Object.assign(Error("Unauthorized"),{statusCode:401});
    return r.rows[0].mailbox_id;
  };
  app.setErrorHandler((error,_req,reply)=>{
    const e=error as Error&{statusCode?:number};
    reply.code(e.statusCode===401?401:e instanceof z.ZodError?400:503)
      .send({error:e.statusCode===401?"Unauthorized":
        e instanceof z.ZodError?"Invalid request":"Native read unavailable"});
  });
  app.get("/api/v1/ready",async()=>{
    await pool.query("SELECT 1 FROM native_imap_observation_cursors LIMIT 0");
    return {status:"ready",scope:"native_private_read_only"};
  });
  app.get("/api/v1/native-imap/folders",async req=>
    readIsolatedNativeFolders(pool,await owner(sessionSecret(req)),grant));
  app.get("/api/v1/messages",async req=>
    readIsolatedNativeMailboxPage(pool,await owner(sessionSecret(req)),
      query.parse(req.query),grant));
  app.get("/api/v1/messages/:id",async (req,reply)=>{
    const mailboxId=await owner(sessionSecret(req));
    const {id:messageId}=z.object({id}).parse(req.params);
    const m=await readIsolatedNativeMessage(pool,mailboxId,messageId,grant);
    if(!m)return reply.code(404).send({error:"Not found"});
    return m;
  });
  return app;
}

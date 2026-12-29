/**
 * HLP-251: dormant integration of the *actual* Maildir mirror operations
 * with the shared PostgreSQL mailbox lease. Never called by main.ts.
 *
 * This disposable entry point refuses all non-CI databases and non-private
 * /tmp roots. A delivery lease is committed BEFORE touching Maildir, then a
 * second transaction locks that generation across external operations. On
 * crash, the durable delivery role survives and blocks automatic handover.
 * Native I/O still needs independent reconciliation; not writable authority.
 */
import {
  lstat,
  realpath,
} from "node:fs/promises";
import {
  tmpdir,
} from "node:os";
import {
  basename,
  relative,
  resolve,
} from "node:path";
import type {
  Readable,
} from "node:stream";
import type {
  Pool,
  PoolClient,
} from "pg";
import {
  renewInactiveMailboxLease,
  withCommittedInactiveDeliveryLease,
} from "../../../packages/database/src/native-imap-inactive-shared-lease.js";
import type {
  MailboxLease,
} from "../../../packages/database/src/native-imap-inactive-shared-lease.js";
import {
  mirrorImapMessages,
} from "./mirror.js";
import type {
  ImapSourceMessage,
} from "./mirror.js";

function isolated():void{
  if(process.env.GITHUB_ACTIONS!=="true"||
     process.env.NODE_ENV!=="test"||
     process.env.HLP251_RUN_MUTATION_SQL!=="1"||
     process.env.HLP251_NATIVE_SANDBOX_MODE!=="isolated"||
     !process.env.TEST_DATABASE_URL||
     process.env.DATABASE_URL!==process.env.TEST_DATABASE_URL)
    throw Error("HLP251_FENCED_MIRROR_DISABLED");
  const u=new URL(process.env.TEST_DATABASE_URL);
  if(u.protocol!=="postgresql:"||u.hostname!=="127.0.0.1"||
     !/^\d{2,5}$/.test(u.port)||
     !/^\/hlp251_[a-z0-9_]*_test$/.test(u.pathname))
    throw Error("HLP251_FENCED_MIRROR_UNSAFE_DATABASE");
}
export async function runInactiveFencedMirror(opts:{
  pool:Pool;
  mailboxHolderId:string;
  root:string;
  rows:readonly ImapSourceMessage[];
  activeAccounts:readonly string[];
  readSource:(storageKey:string)=>Readable;
}):Promise<{accounts:number;messages:number;added:number;removed:number}>{
  isolated();
  const root=resolve(opts.root);
  const temp=await realpath(tmpdir());
  const within=relative(temp,root);
  if(!within||within.startsWith("..")||!basename(root).startsWith("hlp251-"))
    throw Error("HLP251_FENCED_MIRROR_UNSAFE_ROOT");
  const stat=await lstat(root);
  if(!stat.isDirectory()||stat.isSymbolicLink()||
     (stat.mode&0o077)!==0||
     (process.getuid&&stat.uid!==process.getuid())||
     await realpath(root)!==root)
    throw Error("HLP251_FENCED_MIRROR_NONPRIVATE_ROOT");
  const contexts=new Map<string,{db:PoolClient;lease:MailboxLease}>();
  const beforeMutation=async(mailboxId:string)=>{
    const current=contexts.get(mailboxId);
    if(!current||!await renewInactiveMailboxLease(current.db,current.lease))
      throw Error("HLP251_FENCED_MIRROR_LEASE_LOST");
  };
  return mirrorImapMessages(opts.rows,root,opts.readSource,opts.activeAccounts,
    beforeMutation,async(mailboxId,operation)=>{
      const claim=await withCommittedInactiveDeliveryLease(opts.pool,mailboxId,
        opts.mailboxHolderId,async(db,lease)=>{
          contexts.set(mailboxId,{db,lease});
          try{await operation();}
          finally{contexts.delete(mailboxId);}
        });
      if(claim.status!=="committed")
        throw Error("HLP251_FENCED_MIRROR_LEASE_HELD");
    });
}

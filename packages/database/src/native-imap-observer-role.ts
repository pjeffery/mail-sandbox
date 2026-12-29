import type {Pool} from "pg";
/** HLP-274 dedicated observer SQL identity, distinct from shared API and
 * outbound writer. The installed schema and effective role are checked on
 * the same pool used to read QRESYNC checkpoints and admit receipts.
 */
export async function assertNativeObserverDatabaseRole(pool:Pool):Promise<void>{
  const checked=await pool.query<{
    latest:string|null;lease:string|null;checkpoints:string|null;
  }>("SELECT (SELECT name FROM schema_migrations ORDER BY name DESC LIMIT 1) AS latest,"+
     " to_regclass('public.native_imap_observer_leases')::text AS lease,"+
     " to_regclass('public.native_imap_qresync_checkpoints')::text AS checkpoints");
  if(checked.rows[0]?.latest!=="071_native_imap_cross_folder_p4.sql"||
     !checked.rows[0].lease||!checked.rows[0].checkpoints)
    throw Error("HLP274_NATIVE_OBSERVER_SCHEMA_NOT_READY");
  const rights=await pool.query<{
    principal:string;login:string;is_member:boolean;
    is_super:boolean;can_create_roles:boolean;can_create_db:boolean;
    can_login:boolean;can_read_account:boolean;can_read_password_hash:boolean;
    can_read_email:boolean;can_read_checkpoint:boolean;
    can_write_projection:boolean;can_insert_receipt:boolean;
    can_write_outbox:boolean;can_update_account:boolean;
    can_write_reconciliation:boolean;can_read_messages:boolean;can_read_raw_key:boolean;
    can_create_schema:boolean;
  }>("SELECT current_user AS principal,session_user AS login,"+
     " pg_has_role(session_user,'mail_sandbox_native_observer','MEMBER') AS is_member,"+
     " r.rolsuper AS is_super,r.rolcreaterole AS can_create_roles,"+
     " r.rolcreatedb AS can_create_db,r.rolcanlogin AS can_login,"+
     " has_column_privilege(current_user,'public.accounts','namespace_id','SELECT') AS can_read_account,"+
     " has_column_privilege(current_user,'public.accounts','password_hash','SELECT') AS can_read_password_hash,"+
     " has_column_privilege(current_user,'public.accounts','email_address','SELECT') AS can_read_email,"+
     " has_table_privilege(current_user,'public.native_imap_qresync_checkpoints','SELECT') AS can_read_checkpoint,"+
     " has_table_privilege(current_user,'public.native_imap_projection_copies','UPDATE') AS can_write_projection,"+
     " has_table_privilege(current_user,'public.native_imap_witness_receipts','INSERT') AS can_insert_receipt,"+
     " has_table_privilege(current_user,'public.imap_delivery_outbox','UPDATE') AS can_write_outbox,"+
     " has_table_privilege(current_user,'public.accounts','UPDATE') AS can_update_account,"+
     " has_table_privilege(current_user,'public.native_imap_reconciliation_evidence','UPDATE') AS can_write_reconciliation,"+
     " has_table_privilege(current_user,'public.messages','SELECT') AS can_read_messages,"+
     " has_column_privilege(current_user,'public.messages','raw_message','SELECT') AS can_read_raw_key,"+
     " has_schema_privilege(current_user,'public','CREATE') AS can_create_schema"+
     " FROM pg_roles r WHERE r.rolname=current_user");
  const x=rights.rows[0];
  if(!x||x.principal!=="mail_sandbox_native_observer"||
     x.login!=="mail_sandbox_native_observer_login"||!x.is_member||
     x.is_super||x.can_create_roles||x.can_create_db||x.can_login||
     !x.can_read_account||x.can_read_password_hash||x.can_read_email||
     !x.can_read_checkpoint||!x.can_write_projection||
     !x.can_insert_receipt||x.can_write_outbox||x.can_update_account||
     x.can_write_reconciliation||x.can_read_messages||!x.can_read_raw_key||
     x.can_create_schema)
    throw Error("HLP274_NATIVE_OBSERVER_SQL_ROLE_HOLD");
}

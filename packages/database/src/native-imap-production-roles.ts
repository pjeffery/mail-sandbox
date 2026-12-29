/** HLP-274: authenticate a dedicated, least-privilege native delivery SQL
 * identity. The shared Fastify/SMTP mail_sandbox_runtime role is invalid.
 * Role/session checks must be performed on the same Pool that writes outbox.
 */
import type {Pool} from "pg";
export async function assertNativeWriterDatabaseRole(pool:Pool):Promise<void>{
  const schema=await pool.query<{
    outbox:string|null;leases:string|null;latest:string|null
  }>("SELECT to_regclass('public.imap_delivery_outbox')::text AS outbox,"+
     " to_regclass('public.native_imap_observer_leases')::text AS leases,"+
     " (SELECT name FROM schema_migrations ORDER BY name DESC LIMIT 1) AS latest");
  if(!schema.rows[0]?.outbox||!schema.rows[0]?.leases||
     schema.rows[0].latest!=="071_native_imap_cross_folder_p4.sql")
    throw Error("HLP274_NATIVE_WRITER_SCHEMA_NOT_READY");
  const privileges=await pool.query<{
    principal:string;login:string;is_member:boolean;is_super:boolean;
    can_create_roles:boolean;can_create_db:boolean;can_login:boolean;
    can_write_outbox:boolean;can_update_lease:boolean;
    can_update_account:boolean;can_write_reconciliation:boolean;
    can_delete_outbox:boolean;can_create_schema:boolean;
    can_read_password_hash:boolean;can_read_email:boolean;
  }>("SELECT current_user AS principal, session_user AS login,"+
     " pg_has_role(session_user,'mail_sandbox_native_writer','MEMBER') AS is_member,"+
     " r.rolsuper AS is_super,r.rolcreaterole AS can_create_roles,"+
     " r.rolcreatedb AS can_create_db,r.rolcanlogin AS can_login,"+
     " has_table_privilege(current_user,'public.imap_delivery_outbox','UPDATE') AS can_write_outbox,"+
     " has_table_privilege(current_user,'public.native_imap_observer_leases','UPDATE') AS can_update_lease,"+
     " has_table_privilege(current_user,'public.accounts','UPDATE') AS can_update_account,"+
     " has_column_privilege(current_user,'public.accounts','password_hash','SELECT') AS can_read_password_hash,"+
     " has_column_privilege(current_user,'public.accounts','email_address','SELECT') AS can_read_email,"+
     " has_table_privilege(current_user,'public.native_imap_reconciliation_evidence','UPDATE') AS can_write_reconciliation,"+
     " has_table_privilege(current_user,'public.imap_delivery_outbox','DELETE') AS can_delete_outbox,"+
     " has_schema_privilege(current_user,'public','CREATE') AS can_create_schema"+
     " FROM pg_roles r WHERE r.rolname=current_user");
  const x=privileges.rows[0];
  if(!x||x.principal!=="mail_sandbox_native_writer"||
     x.login!=="mail_sandbox_native_writer_login"||!x.is_member||
     x.is_super||x.can_create_roles||x.can_create_db||x.can_login||
     !x.can_write_outbox||!x.can_update_lease||x.can_update_account||
     x.can_write_reconciliation||x.can_delete_outbox||x.can_create_schema||
     x.can_read_password_hash||x.can_read_email)
    throw Error("HLP274_NATIVE_WRITER_SQL_ROLE_HOLD");
}

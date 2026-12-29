/**
 * HLP-251: single-flight mirror scheduling and graceful quiescence.
 * No timers are started until start() finishes its first complete sync.
 * A failed periodic sync is terminal in guarded mode: retries must not
 * resume SQL snapshots after a lease/observer takeover.
 */
export function createImapMirrorScheduler<T>(opts:{
  run:()=>Promise<T>;
  intervalMs:number;
  onFailure:(error:unknown)=>void;
  haltOnFailure?:boolean;
}){
  if(!Number.isSafeInteger(opts.intervalMs)||opts.intervalMs<1)
    throw Error("INVALID_IMAP_MIRROR_INTERVAL");
  let stopped=false;
  let started=false;
  let failed=false;
  let active:Promise<T>|undefined;
  let timer:NodeJS.Timeout|undefined;
  function unschedule(){
    if(timer){clearTimeout(timer);timer=undefined;}
  }
  function schedule(){
    if(stopped||!started)return;
    unschedule();
    timer=setTimeout(()=>{
      timer=undefined;
      void cycle().catch(()=>{});
    },opts.intervalMs);
  }
  function cycle():Promise<T>{
    if(stopped)return Promise.reject(Error("IMAP_MIRROR_QUIESCING"));
    if(active)return active;
    unschedule();
    const task=Promise.resolve().then(opts.run);
    active=task;
    void task.then(
      ()=>{
        if(active===task)active=undefined;
        schedule();
      },
      error=>{
        // A failed fenced mutation is uncertain. Legacy snapshot errors
        // remain retryable, as before this opt-in integration.
        failed=failed || opts.haltOnFailure!==false;
        if(active===task)active=undefined;
        if(!stopped && started){
          if(opts.haltOnFailure!==false){stopped=true;unschedule();}
          opts.onFailure(error);
          schedule();
        }
      },
    );
    return task;
  }
  return {
    async start():Promise<T>{
      if(started||stopped)throw Error("IMAP_MIRROR_ALREADY_STARTED_OR_STOPPED");
      try{
        const first=await cycle();
        started=true;
        schedule();
        return first;
      }catch(error){
        failed=true;
        stopped=true;
        unschedule();
        throw error;
      }
    },
    runNow:()=>cycle(),
    async stop():Promise<void>{
      stopped=true;
      unschedule();
      if(active)await active.then(()=>{},()=>{});
      if(failed)throw Error("IMAP_MIRROR_DRAIN_FAILED");
    },
    get quiescing(){return stopped;},
    get inflight(){return active?1:0;},
  };
}

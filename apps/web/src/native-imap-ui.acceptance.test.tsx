// @vitest-environment jsdom
/**
 * HLP-251: mount the REAL React mailbox component, not a synthetic
 * screenshot. Inactive UI acceptance: no production flag/API route activated.
 * The server projection is represented by the already-tested immutable
 * read model with the same /api/v1/messages response shape.
 */
import {
  afterEach,
  describe,
  expect,
  it,
  vi,
} from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import {
  Mailbox,
} from "./Mailbox";
import type {
  Message,
} from "./mailbox-client";

const source:Message={
  id:"00000000-0000-4000-8000-000000000251",
  subject:"HLP251 native test message",
  from_header:"Example Sender <sender@fixture.test>",
  mail_from:"sender@fixture.test",
  received_at:"2026-10-26T09:00:00.000Z",
  size_bytes:194,
  recipients:[],
  previewUrl:"/message/test-only",
  text_body:"",
  html_body:"",
  headers:[],
  date_header:null,
  message_id_header:null,
  folder:"inbox",
  is_read:false,
  attachments:[],
};
const response=(messages:Message[])=>({
  messages,total:messages.length,page:1,limit:10,source:"native_imap",
});
const apiReply=(value:ReturnType<typeof response>)=>new Response(
  JSON.stringify(value),{status:200,headers:{"Content-Type":"application/json"}},
);

afterEach(()=>{
  cleanup();
  vi.unstubAllGlobals();
});

describe("HLP-251 dormant native mailbox UI acceptance",()=>{
  it("renders native unread, observed Seen and confirmed expunge without a second SQL authority",async()=>{
    let native=response([{...source,is_read:false}]);
    const requests:string[]=[];
    vi.stubGlobal("fetch",vi.fn(async(path:string|URL)=>{
      const route=String(path);
      requests.push(route);
      if(route==="/api/v1/native-imap/folders")
        return new Response(JSON.stringify({
          source:"native_imap",folders:["inbox","sent"],
        }),{status:200,headers:{"Content-Type":"application/json"}});
      return apiReply(native);
    }));
    const opened:Message[]=[];
    render(<Mailbox onOpen={message=>opened.push(message)} />);
    const row=()=>screen.queryByText(source.subject)?.closest("tr")||null;
    await waitFor(()=>expect(row()?.classList.contains("unread")).toBe(true));
    // Dovecot STORE is authoritative even if SQL messages.is_read still false.
    native=response([{...source,is_read:true}]);
    fireEvent.click(screen.getByRole("button",{name:"Refresh mailbox"}));
    await waitFor(()=>expect(row()?.classList.contains("unread")).toBe(false));
    fireEvent.click(screen.getByRole("button",{name:source.subject}));
    expect(opened).toHaveLength(1);
    expect(opened[0].is_read).toBe(true);
    // A witnessed EXPUNGE tombstone removes this entry from both API and UI.
    native=response([]);
    fireEvent.click(screen.getByRole("button",{name:"Refresh mailbox"}));
    await waitFor(()=>expect(screen.queryByText(source.subject)).toBeNull());
    expect(screen.getByText("No Inbox messages yet")).toBeTruthy();
    expect(requests.length).toBeGreaterThanOrEqual(3);
    expect(requests.some(url=>url==="/api/v1/native-imap/folders")).toBe(true);
    expect(requests.every(url=>url.startsWith("/api/v1/messages?")||
      url==="/api/v1/native-imap/folders")).toBe(true);
  });

  it("fails visibly closed if its authenticated mailbox API refuses the session",async()=>{
    vi.stubGlobal("fetch",vi.fn(async()=>new Response(
      JSON.stringify({error:"Session no longer active"}),{
        status:401,headers:{"Content-Type":"application/json"},
      },
    )));
    render(<Mailbox onOpen={()=>{throw new Error("Unexpected open");}} />);
    await waitFor(()=>expect(screen.getByRole("alert").textContent)
      .toContain("Session no longer active"));
    expect(screen.queryByText(source.subject)).toBeNull();
  });
});

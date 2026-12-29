// @vitest-environment jsdom
import React from "react";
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
  type Message,
} from "./App";

const original: Message = {
  id:"inbox-1",
  subject:"Question about arrival",
  from_header:"Alice <alice@example.test>",
  mail_from:"alice@example.test",
  received_at:"2026-10-31T00:00:00.000Z",
  size_bytes:100,
  recipients:[{kind:"to",address:"me@example.test",name:""}],
  previewUrl:"/message/preview-in",
  text_body:"Hello",html_body:"",headers:[],date_header:null,
  message_id_header:"<original@external.test>",
  folder:"inbox",is_read:false,attachments:[],submission_source:"smtp",
};
const sent: Message = {
  ...original,id:"sent-1",subject:"Re: Question about arrival",
  message_id_header:"<reply@mydomain.test>",
  in_reply_to_header:"<original@external.test>",
  references_header:"<original@external.test>",
  folder:"sent",is_read:true,submission_source:"web",
  recipients:[{kind:"to",address:"alice@example.test",name:"Alice"}],
  received_at:"2026-10-31T00:01:00.000Z",
};
const unrelated: Message = {
  ...original,id:"inbox-other",
  message_id_header:"<unrelated@external.test>",
  received_at:"2026-10-31T00:02:00.000Z",
};
afterEach(()=>{cleanup();vi.restoreAllMocks();});

describe("unified Inbox/Sent conversations",()=>{
  it("uses authenticated Inbox and Sent listings, merges replies and keeps unrelated messages separate",async()=>{
    const open=vi.fn();
    const fetch=vi.fn(async(input:RequestInfo|URL)=>{
      const url=new URL(String(input),"http://localhost");
      const folder=url.searchParams.get("folder");
      const list=folder==="inbox"?[original,unrelated]:folder==="sent"?[sent]:[original,sent,unrelated];
      return {ok:true,status:200,json:async()=>({messages:list,total:list.length})} as Response;
    });
    vi.stubGlobal("fetch",fetch);
    render(<Mailbox onOpen={open}/>);
    expect(await screen.findByRole("heading",{name:/Inbox 2/})).toBeTruthy();
    expect(screen.getByRole("switch",{name:"Group replies"})).toBeTruthy();

    fireEvent.click(screen.getByRole("tab",{name:"Conversations"}));
    expect(await screen.findByRole("heading",{name:/Conversations 3/})).toBeTruthy();
    await waitFor(()=>expect(document.querySelectorAll(".message-row")).toHaveLength(2));
    expect(screen.getByRole("columnheader",{name:"From / To"})).toBeTruthy();
    expect(screen.getByText(/1 threads/)).toBeTruthy();
    expect(screen.getAllByText("Inbox ·")).toHaveLength(2);
    expect(screen.queryByRole("switch",{name:"Group replies"})).toBeNull();

    const calls=fetch.mock.calls.map(([input])=>new URL(String(input),"http://localhost"));
    expect(calls.some(url=>url.searchParams.get("folder")==="inbox" && url.searchParams.get("limit")==="100")).toBe(true);
    expect(calls.some(url=>url.searchParams.get("folder")==="sent" && url.searchParams.get("limit")==="100")).toBe(true);
    expect(calls.every(url=>url.searchParams.get("folder")!=="conversations")).toBe(true);

    const expand=screen.getByRole("button",{name:/Expand replies to Question about arrival/});
    fireEvent.click(expand);
    expect(document.querySelectorAll(".message-row")).toHaveLength(3);
    expect(document.querySelectorAll(".conversation-child")).toHaveLength(1);
    expect(screen.getByText("Sent ·")).toBeTruthy();
    expect(screen.getAllByText("alice@example.test").length).toBeGreaterThanOrEqual(2);
    fireEvent.click(screen.getByRole("button",{name:"Re: Question about arrival"}));
    expect(open).toHaveBeenCalledWith(sent);

    fireEvent.click(screen.getByRole("tab",{name:"Sent"}));
    expect(await screen.findByRole("heading",{name:/Sent 1/})).toBeTruthy();
    await waitFor(()=>expect(document.querySelectorAll(".message-row")).toHaveLength(1));
    expect(screen.getByRole("columnheader",{name:"To"})).toBeTruthy();
    expect(screen.getByRole("switch",{name:"Group replies"})).toBeTruthy();
  });

  it("searches both folders together without leaking a sentinel folder name",async()=>{
    const requests:string[]=[];
    vi.stubGlobal("fetch",vi.fn(async(input:RequestInfo|URL)=>{
      requests.push(String(input));
      const folder=new URL(String(input),"http://localhost").searchParams.get("folder");
      return {ok:true,status:200,json:async()=>({messages:folder==="sent"?[sent]:[original],total:1})} as Response;
    }));
    render(<Mailbox onOpen={()=>{}} initialFolder="conversations"/>);
    expect(await screen.findByRole("heading",{name:/Conversations 2/})).toBeTruthy();
    fireEvent.change(screen.getByRole("textbox",{name:"Search all messages"}),{target:{value:"arrival"}});
    await waitFor(()=>expect(requests.some(url=>url.includes("q=arrival"))).toBe(true));
    expect(requests.some(url=>url.includes("folder=inbox") && url.includes("q=arrival"))).toBe(true);
    expect(requests.some(url=>url.includes("folder=sent") && url.includes("q=arrival"))).toBe(true);
    expect(requests.every(url=>!url.includes("folder=conversations"))).toBe(true);
  });
});

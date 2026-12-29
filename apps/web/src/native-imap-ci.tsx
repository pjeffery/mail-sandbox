// HLP-251 CI ONLY. Not referenced by the production index.html or routes.
import React from "react";
import {
  createRoot,
} from "react-dom/client";
import {
  Mailbox,
} from "./Mailbox";
const root=document.getElementById("root");
if(!root)throw new Error("HLP251_UI_NO_TEST_ROOT");
createRoot(root).render(
  <Mailbox onOpen={()=>{}} initialFolder="inbox" />
);

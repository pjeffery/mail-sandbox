import { useState } from "react";

export function CopyButton({ value, label = "Copy" }: { value: string; label?: string }) {
  const [status, setStatus] = useState("");
  return (
    <button
      type="button"
      className="subtle"
      onClick={() =>
        void navigator.clipboard
          .writeText(value)
          .then(() => setStatus("Copied"))
          .catch(() => setStatus("Select and copy manually"))
      }
    >
      {status || label}
    </button>
  );
}
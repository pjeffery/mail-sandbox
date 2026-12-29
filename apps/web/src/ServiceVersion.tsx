import { appPath } from "./mailbox-client.js";
import {
  useEffect,
  useState,
} from "react";

type ServiceInfo = {
  name: string;
  version: string;
};

export function ServiceVersion() {
  const [info, setInfo] = useState<ServiceInfo | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    fetch("/api/v1/info", { signal: controller.signal })
      .then((response) => (response.ok ? response.json() : Promise.reject()))
      .then((value: ServiceInfo) => setInfo(value))
      .catch(() => setInfo(null));
    return () => controller.abort();
  }, []);

  if (!info) return <a href={appPath("/release-notes.html")}>Release notes</a>;
  return (
    <a
      href={appPath("/release-notes.html")}
      title={`${info.name} ${info.version} — release notes`}
    >
      Version {info.version}
    </a>
  );
}

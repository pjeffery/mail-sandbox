import "./signup-domain.css";

const friendlyNames: Record<string, string> = {
  "sample-app.internal": "Sample-App",
  "sample-school.internal": "Sample-School",
  "sample-travel.internal": "Sample-Travel",
  "shortlink.internal": "ShortLink",
  "freemail.example": "FreeMail",
  "cloudmail.internal": "CloudMail",
};

const preferredOrder = [
  "sample-app.internal",
  "sample-school.internal",
  "sample-travel.internal",
  "shortlink.internal",
  "freemail.example",
  "cloudmail.internal",
];

function orderedDomains(domains: string[]) {
  const configured = [...new Set(domains.map((d) => d.toLowerCase()))];
  const preferred = preferredOrder.filter((d) => configured.includes(d));
  const additional = configured
    .filter((d) => !preferredOrder.includes(d))
    .sort((a, b) => a.localeCompare(b));
  return [...preferred, ...additional];
}

export function SignupDomainPicker({
  domains,
  value,
  disabled = false,
  onChange,
}: {
  domains: string[];
  value: string;
  disabled?: boolean;
  onChange: (domain: string) => void;
}) {
  return (
    <label className="signup-domain">
      Email domain
      <select
        aria-label="Email domain"
        value={value}
        disabled={disabled}
        onChange={(event) => onChange(event.target.value)}
      >
        <option value="">Random</option>
        {orderedDomains(domains).map((domain) => (
          <option key={domain} value={domain}>
            {friendlyNames[domain] ?? domain}
          </option>
        ))}
      </select>
      <small>
        Random chooses one of the configured internal domains for this account.
      </small>
    </label>
  );
}

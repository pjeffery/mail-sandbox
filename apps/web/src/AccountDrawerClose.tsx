export function AccountDrawerClose({
  label,
  onClick,
  disabled = false,
}: {
  label: string;
  onClick: () => void;
  disabled?: boolean;
}) {
  return (
    <button
      type="button"
      className="account-drawer-close"
      data-account-drawer-close
      aria-label={`Close ${label}`}
      title={`Close ${label}`}
      onClick={onClick}
      disabled={disabled}
    >
      <svg viewBox="0 0 24 24" aria-hidden="true" focusable="false">
        <path d="M5 5 19 19 M19 5 5 19" />
      </svg>
    </button>
  );
}

import {
  useEffect,
  useState,
  type FormEvent,
} from "react";
import { FontAwesomeIcon } from "@fortawesome/react-fontawesome";
import {
  faEye,
  faEyeSlash,
} from "@fortawesome/free-solid-svg-icons";
import { api } from "./mailbox-client";
import { AccountDrawerClose } from "./AccountDrawerClose";
import { useAccountDrawer } from "./useAccountDrawer";

export type ProfileUser = {
  id: string;
  email: string;
  firstName: string;
  lastName: string;
};

type Props = {
  open: boolean;
  user: ProfileUser;
  onClose: () => void;
  onUpdated: (user: ProfileUser) => void;
};

function PasswordField({
  label,
  value,
  onChange,
  autoComplete,
  visible,
  onToggle,
  disabled,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  autoComplete: string;
  visible: boolean;
  onToggle: () => void;
  disabled: boolean;
}) {
  return (
    <label>
      {label}
      <span className="profile-password-field">
        <input
          type={visible ? "text" : "password"}
          value={value}
          autoComplete={autoComplete}
          maxLength={512}
          onChange={(event) => onChange(event.target.value)}
          disabled={disabled}
        />
        <button
          type="button"
          className="subtle password-reveal"
          aria-pressed={visible}
          aria-label={
            visible
              ? `Hide ${label.toLowerCase()}`
              : `Show ${label.toLowerCase()}`
          }
          title={
            visible
              ? `Hide ${label.toLowerCase()}`
              : `Show ${label.toLowerCase()}`
          }
          onClick={onToggle}
          disabled={disabled}
        >
          <FontAwesomeIcon
            icon={visible ? faEyeSlash : faEye}
            aria-hidden="true"
          />
        </button>
      </span>
    </label>
  );
}

export function ProfileDialog({ open, user, onClose, onUpdated }: Props) {
  const [firstName, setFirstName] = useState(user.firstName);
  const [lastName, setLastName] = useState(user.lastName);
  const [profileBusy, setProfileBusy] = useState(false);
  const [profileMessage, setProfileMessage] = useState("");
  const [profileError, setProfileError] = useState("");

  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showCurrent, setShowCurrent] = useState(false);
  const [showNew, setShowNew] = useState(false);
  const [showConfirm, setShowConfirm] = useState(false);
  const [passwordBusy, setPasswordBusy] = useState(false);
  const [passwordMessage, setPasswordMessage] = useState("");
  const [passwordError, setPasswordError] = useState("");

  useEffect(() => {
    if (!open) return;
    setFirstName(user.firstName);
    setLastName(user.lastName);
    setProfileMessage("");
    setProfileError("");
    setCurrentPassword("");
    setNewPassword("");
    setConfirmPassword("");
    setPasswordMessage("");
    setPasswordError("");
    setShowCurrent(false);
    setShowNew(false);
    setShowConfirm(false);
  }, [open, user]);

  const busy = profileBusy || passwordBusy;
  const panelRef = useAccountDrawer(open, onClose, busy);
  if (!open) return null;

  const profileChanged =
    firstName.trim() !== user.firstName || lastName.trim() !== user.lastName;

  async function saveProfile(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setProfileBusy(true);
    setProfileMessage("");
    setProfileError("");
    try {
      const updated = (await api("/me", {
        method: "PATCH",
        body: JSON.stringify({
          firstName: firstName.trim(),
          lastName: lastName.trim(),
        }),
      })) as ProfileUser;
      onUpdated(updated);
      setProfileMessage("Profile updated.");
    } catch (caught) {
      setProfileError((caught as Error).message);
    } finally {
      setProfileBusy(false);
    }
  }

  async function changePassword(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setPasswordMessage("");
    setPasswordError("");
    if (newPassword.length < 12) {
      setPasswordError("New password must be at least 12 characters.");
      return;
    }
    if (newPassword !== confirmPassword) {
      setPasswordError("New password and confirmation do not match.");
      return;
    }
    setPasswordBusy(true);
    try {
      await api("/me/password", {
        method: "POST",
        body: JSON.stringify({ currentPassword, newPassword }),
      });
      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");
      setPasswordMessage(
        "Password changed. Your web and SMTP password are now updated, and other signed-in sessions have been ended.",
      );
    } catch (caught) {
      setPasswordError((caught as Error).message);
    } finally {
      setPasswordBusy(false);
    }
  }

  return (
    <div
      className="profile-backdrop account-drawer-backdrop"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget && !busy) onClose();
      }}
    >
      <section
        className="profile-dialog panel account-drawer-panel"
        ref={panelRef}
        tabIndex={-1}
        role="dialog"
        aria-modal="true"
        aria-labelledby="profile-title"
      >
        <div className="toolbar profile-dialog-header account-drawer-header">
          <div>
            <span className="eyebrow">ACCOUNT</span>
            <h1 id="profile-title">Profile</h1>
          </div>
          <div className="spacer" />
          <AccountDrawerClose
            label="profile"
            onClick={onClose}
            disabled={busy}
          />
        </div>

        <form
          className="profile-section"
          onSubmit={(event) => void saveProfile(event)}
        >
          <div>
            <h2>Profile details</h2>
            <p className="muted">
              Your display name is used when sending mail from the browser.
            </p>
          </div>
          <div className="profile-name-grid">
            <label>
              First name
              <input
                value={firstName}
                maxLength={100}
                autoComplete="given-name"
                onChange={(event) => setFirstName(event.target.value)}
                disabled={profileBusy}
              />
            </label>
            <label>
              Last name
              <input
                value={lastName}
                maxLength={100}
                autoComplete="family-name"
                onChange={(event) => setLastName(event.target.value)}
                disabled={profileBusy}
              />
            </label>
          </div>
          <label className="profile-readonly-field">
            <span className="profile-readonly-label">
              <span>Email address</span>
              <span className="profile-readonly-badge">Fixed</span>
            </span>
            <span
              className="profile-readonly-input"
              title="This email address is fixed for this mailbox"
            >
              <span className="profile-readonly-icon" aria-hidden="true">
                <svg viewBox="0 0 24 24">
                  <rect x="6" y="10" width="12" height="9" rx="2" />
                  <path d="M8.5 10V7.5a3.5 3.5 0 0 1 7 0V10" />
                </svg>
              </span>
              <input
                aria-label="Email address"
                value={user.email}
                readOnly
                aria-readonly="true"
                aria-describedby="profile-email-help"
              />
            </span>
            <span id="profile-email-help" className="profile-readonly-help">
              This address is fixed for this mailbox and can&apos;t be changed
              here.
            </span>
          </label>
          {profileMessage && (
            <p className="notice" role="status">
              {profileMessage}
            </p>
          )}
          {profileError && (
            <p className="error" role="alert">
              {profileError}
            </p>
          )}
          <div className="profile-actions">
            <button type="submit" disabled={profileBusy || !profileChanged}>
              {profileBusy ? "Saving…" : "Save profile"}
            </button>
          </div>
        </form>

        <form
          className="profile-section"
          onSubmit={(event) => void changePassword(event)}
        >
          <div>
            <h2>Change password</h2>
            <p className="muted">
              This password is shared by the web mailbox and SMTP login.
              Changing it keeps this session signed in and ends your other web
              sessions.
            </p>
          </div>
          <PasswordField
            label="Current password"
            value={currentPassword}
            onChange={setCurrentPassword}
            autoComplete="current-password"
            visible={showCurrent}
            onToggle={() => setShowCurrent((value) => !value)}
            disabled={passwordBusy}
          />
          <PasswordField
            label="New password"
            value={newPassword}
            onChange={setNewPassword}
            autoComplete="new-password"
            visible={showNew}
            onToggle={() => setShowNew((value) => !value)}
            disabled={passwordBusy}
          />
          <PasswordField
            label="Confirm new password"
            value={confirmPassword}
            onChange={setConfirmPassword}
            autoComplete="new-password"
            visible={showConfirm}
            onToggle={() => setShowConfirm((value) => !value)}
            disabled={passwordBusy}
          />
          <p className="muted profile-password-rule">
            Use at least 12 characters.
          </p>
          {passwordMessage && (
            <p className="notice" role="status">
              {passwordMessage}
            </p>
          )}
          {passwordError && (
            <p className="error" role="alert">
              {passwordError}
            </p>
          )}
          <div className="profile-actions">
            <button
              type="submit"
              disabled={
                passwordBusy ||
                !currentPassword ||
                !newPassword ||
                !confirmPassword
              }
            >
              {passwordBusy ? "Changing…" : "Change password"}
            </button>
          </div>
        </form>
      </section>
    </div>
  );
}

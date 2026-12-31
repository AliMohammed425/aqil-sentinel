import { QRCodeSVG } from "qrcode.react";
import { useState } from "react";
import {
  ShieldCheck,
  ArrowRight,
  KeyRound,
  Eye,
  EyeOff,
  Activity,
  Fingerprint,
} from "lucide-react";
import { api, Field } from "./api";

export function Brand() {
  return (
    <div className="brand">
      <ShieldCheck size={29} />
      AQIL <span>Sentinel</span>
    </div>
  );
}

function Emblem() {
  return (
    <svg className="art" viewBox="0 0 480 350" aria-hidden="true">
      <defs>
        <linearGradient id="edge" x2=".8" y2="1">
          <stop stopColor="#c1d6ff" />
          <stop offset=".45" stopColor="#738dff" />
          <stop offset="1" stopColor="#354fcf" />
        </linearGradient>
        <linearGradient id="glass" x2="1" y2=".7">
          <stop stopColor="#6387ff" />
          <stop offset=".5" stopColor="#3048b3" />
          <stop offset="1" stopColor="#111f64" />
        </linearGradient>
        <pattern id="grid" width="60" height="32" patternUnits="userSpaceOnUse">
          <path
            d="M0 0L60 32M60 0L0 32"
            stroke="#758fff"
            strokeOpacity=".18"
            fill="none"
          />
        </pattern>
        <path
          id="shield"
          d="M240 36Q281 64 332 73V146Q331 222 240 268Q149 222 148 146V73Q199 64 240 36Z"
        />
      </defs>
      <rect y="80" width="480" height="270" fill="url(#grid)" />
      {[144, 119, 95, 77].map((r, i) => (
        <ellipse
          key={r}
          cx="240"
          cy="258"
          rx={r}
          ry={r * 0.38}
          fill="none"
          stroke="#688aff"
          opacity={0.35 + i * 0.13}
        />
      ))}
      <path
        d="M35 208L108 247L191 203M452 220L385 256L300 211M60 112L164 169M424 110L321 166"
        stroke="#6486ff"
        fill="none"
      />
      {[
        [35, 208],
        [452, 220],
        [60, 112],
        [424, 110],
        [108, 247],
        [385, 256],
      ].map(([x, y]) => (
        <circle key={x} cx={x} cy={y} r="4" fill="#adc4ff" />
      ))}
      {[12, 8, 4, 0].map((d) => (
        <use
          key={d}
          href="#shield"
          transform={"translate(0 " + d + ")"}
          fill={d ? "#14236e" : "url(#glass)"}
          stroke="url(#edge)"
          strokeWidth="2"
        />
      ))}
      <use
        href="#shield"
        transform="translate(29 18) scale(.88)"
        fill="none"
        stroke="#b9cdff"
        strokeWidth="1.5"
      />
      <path
        d="M240 39V265Q151 219 151 146V75Q202 66 240 39"
        fill="#9cbfff"
        opacity=".14"
      />
      <Fingerprint
        x="196"
        y="99"
        width="88"
        height="88"
        color="#ebf2ff"
        strokeWidth={1.35}
      />
    </svg>
  );
}

function Password() {
  const [visible, set] = useState(false);
  return (
    <div className="password">
      <Field
        label="Password"
        name="password"
        type={visible ? "text" : "password"}
        autoComplete="current-password"
        maxLength={256}
      />
      <button
        type="button"
        className="plain"
        aria-label={visible ? "Hide password" : "Show password"}
        onClick={() => set(!visible)}
      >
        {visible ? <EyeOff /> : <Eye />}
      </button>
    </div>
  );
}

export default function Auth({ mode, enter, overview }) {
  const [step, setStep] = useState("login"),
    [error, fail] = useState(""),
    [busy, wait] = useState(false),
    [data, save] = useState({}),
    [recover, toggle] = useState(false);
  const titles = {
    login: "Sign in",
    start: "Activate account",
    finish: "Set up MFA",
    done: "Save recovery token",
  };
  function reset(to) {
    save({});
    fail("");
    toggle(false);
    setStep(to);
  }
  async function submit(event) {
    event.preventDefault();
    const values = Object.fromEntries(new FormData(event.currentTarget));
    wait(true);
    fail("");
    try {
      if (step === "login") {
        await api("login", values);
        await enter();
      }
      if (step === "start") {
        save({
          ...(await api("enroll/start", values)),
          username: values.username,
        });
        setStep("finish");
      }
      if (step === "finish") {
        if (values.password !== values.confirm)
          throw new Error("Passwords do not match.");
        save(
          await api("enroll/finish", {
            username: data.username,
            challenge: data.challenge,
            password: values.password,
            code: values.code,
          }),
        );
        setStep("done");
      }
    } catch (e) {
      fail(e.message);
    } finally {
      wait(false);
    }
  }
  return (
    <div className="gate">
      <header>
        <Brand />
        <button className="plain" onClick={overview}>
          <Activity />
          Service overview
        </button>
      </header>
      <main className="landing">
        <section className="intro">
          <Emblem />
          <div className="eyebrow">AQIL SENTINEL</div>
          <h2>Security &amp; compliance</h2>
          <p>Identity, access and evidence for your infrastructure.</p>
        </section>
        <section className="auth card">
          <div className="icon">
            <KeyRound />
          </div>
          <h1>{mode === "sso" ? "Enterprise sign-in" : titles[step]}</h1>
          {mode === "sso" ? (
            <p>
              Sign in through your organization’s approved identity gateway.
            </p>
          ) : (
            <>
              <p>
                {
                  {
                    login: "Use your local account to access the workspace.",
                    start: "Enter the one-time password issued by your admin.",
                    finish:
                      "Scan the QR code with your authenticator app, then enter the six-digit code.",
                    done: "Keep this private. It can replace one authenticator code. Wait for a new code before signing in.",
                  }[step]
                }
              </p>
              {step === "done" ? (
                <>
                  <code>{data.recovery}</code>
                  <button className="primary" onClick={() => reset("login")}>
                    I saved my token
                  </button>
                </>
              ) : (
                <form method="post" onSubmit={submit} key={step}>
                  {step !== "finish" && (
                    <Field
                      label="Username"
                      name="username"
                      autoComplete="username"
                      placeholder="Enter username"
                    />
                  )}
                  {step === "start" && (
                    <Field
                      label="One-time password"
                      name="token"
                      type="password"
                      autoComplete="off"
                    />
                  )}
                  {step === "login" && <Password />}
                  {step === "finish" && (
                    <>
                      <QRCodeSVG
                        className="mfa-qr"
                        role="img"
                        aria-label="Authenticator setup QR code"
                        size={224}
                        marginSize={4}
                        level="M"
                        value={`otpauth://totp/AQIL%20Sentinel:${encodeURIComponent(data.username)}?secret=${encodeURIComponent(data.secret)}&issuer=AQIL%20Sentinel&algorithm=SHA1&digits=6&period=30`}
                      />
                      <details>
                        <summary>
                          Can’t scan? Enter the setup key manually
                        </summary>
                        <code>{data.secret}</code>
                      </details>
                      <Field
                        label="New password · 15 characters minimum"
                        type="password"
                        name="password"
                        minLength={15}
                        maxLength={256}
                        autoComplete="new-password"
                      />
                      <Field
                        label="Confirm password"
                        name="confirm"
                        type="password"
                        autoComplete="new-password"
                      />
                    </>
                  )}
                  {step !== "start" && (
                    <Field
                      key={String(recover)}
                      label={recover ? "Recovery token" : "Authenticator code"}
                      name="code"
                      type={recover ? "password" : "text"}
                      inputMode={recover ? "text" : "numeric"}
                      pattern={recover ? undefined : "[0-9]{6}"}
                      placeholder={
                        recover ? "Single-use token" : "6-digit code"
                      }
                      autoComplete="one-time-code"
                    />
                  )}
                  {step === "login" && (
                    <button
                      type="button"
                      className="link"
                      onClick={() => toggle(!recover)}
                    >
                      {recover
                        ? "Use authenticator code"
                        : "Use recovery token"}
                    </button>
                  )}
                  {error && <p role="alert">{error}</p>}
                  <button className="primary" disabled={busy}>
                    {busy
                      ? "Checking…"
                      : step === "login"
                        ? "Sign in"
                        : step === "start"
                          ? "Continue"
                          : "Activate account"}{" "}
                    <ArrowRight />
                  </button>
                </form>
              )}
              {step !== "done" && (
                <div className="switch">
                  <button
                    disabled={busy}
                    className="link"
                    onClick={() => reset(step === "login" ? "start" : "login")}
                  >
                    {step === "login"
                      ? "Activate a new account"
                      : "Back to sign in"}
                  </button>
                </div>
              )}
            </>
          )}
        </section>
      </main>
      <footer>
        <span>Local development</span>
        <span>Phases 10–25 · v0.10.0-dev</span>
      </footer>
    </div>
  );
}

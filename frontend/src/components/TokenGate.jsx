import { useEffect, useState } from "react";
import { api } from "../api.js";

// Shows the app, or asks for the API token once the API says it needs one.
export default function TokenGate({ children }) {
  const [locked, setLocked] = useState(false);
  const [token, setToken] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    const lock = () => setLocked(true);
    window.addEventListener("autorec:unauthorized", lock);
    return () => window.removeEventListener("autorec:unauthorized", lock);
  }, []);

  async function submit(e) {
    e.preventDefault();
    setError("");
    try {
      await api.login(token.trim());
      window.location.reload();
    } catch (err) {
      setError(err.message);
    }
  }

  if (!locked) return children;
  return (
    <main className="token-gate">
      <form onSubmit={submit}>
        <h1>AutoRec</h1>
        <label htmlFor="api-token">API token</label>
        <input id="api-token" type="password" className="field-input" autoFocus autoComplete="current-password"
               value={token} onChange={(e) => setToken(e.target.value)} />
        <button type="submit" className="filter-btn" disabled={!token.trim()}>Sign in</button>
        {error && <div className="form-error" role="alert">{error}</div>}
      </form>
    </main>
  );
}

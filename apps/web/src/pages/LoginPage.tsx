import { Button } from "@axiom/ui";
import { useAuth } from "@/auth/AuthContext";

export function LoginPage() {
  const { signIn, error, status } = useAuth();
  return (
    <main id="main" className="ax-login">
      <div className="ax-login__card">
        <h1>Wigmore Axiom</h1>
        <p>Sign in with your organisation account. Authentication uses Keycloak (OpenID Connect, Authorization Code with PKCE).</p>
        {status === "error" && error && (
          <p role="alert" className="ax-login__error">
            Sign-in failed: {error}
          </p>
        )}
        <Button variant="primary" onClick={() => void signIn(window.location.pathname + window.location.search)} data-testid="sign-in">
          Sign in
        </Button>
      </div>
    </main>
  );
}

"use client";

import { useEffect } from "react";
import { useRouter } from "next/navigation";

const backendBaseUrl = process.env.NEXT_PUBLIC_BACKEND_BASE_URL || "http://localhost:8000";

export default function LoginPage() {
  const router = useRouter();

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const error = params.get("error") || params.get("reason");
    if (error) {
      router.replace(`/login-failed?reason=${encodeURIComponent(error)}`);
    }
  }, [router]);

  function login() {
    window.location.href = `${backendBaseUrl}/auth/microsoft/login`;
  }

  return (
    <main>
      <section className="panel">
        <h1>OIDC PKCE Demo</h1>
        <p>
          This app demonstrates Authorization Code Flow with PKCE using a mocked Microsoft Entra ID provider.
        </p>
        <button type="button" onClick={login}>
          Login with Microsoft
        </button>
      </section>
    </main>
  );
}

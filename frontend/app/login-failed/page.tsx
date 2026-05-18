"use client";

import Link from "next/link";
import { useEffect, useState } from "react";

export default function LoginFailedPage() {
  const [reason, setReason] = useState<string | null>(null);

  useEffect(() => {
    setReason(new URLSearchParams(window.location.search).get("reason"));
  }, []);

  return (
    <main>
      <section className="panel">
        <h1>Login or logout failed</h1>
        {reason ? <p className="error">Reason: {reason}</p> : <p>Something went wrong during authentication.</p>}
        <Link className="button" href="/login">
          Return to login
        </Link>
      </section>
    </main>
  );
}

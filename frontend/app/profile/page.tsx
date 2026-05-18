"use client";

import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";

const backendBaseUrl = process.env.NEXT_PUBLIC_BACKEND_BASE_URL || "http://localhost:8000";

type Profile = {
  id: string;
  name: string;
  email: string;
  roles: string[];
};

export default function ProfilePage() {
  const router = useRouter();
  const [profile, setProfile] = useState<Profile | null>(null);
  const [loading, setLoading] = useState(true);
  const [logoutError, setLogoutError] = useState<string | null>(null);

  useEffect(() => {
    async function loadProfile() {
      try {
        const response = await fetch(`${backendBaseUrl}/me`, {
          credentials: "include"
        });
        if (response.status === 401) {
          router.replace("/login");
          return;
        }
        if (!response.ok) {
          router.replace("/login-failed?reason=profile_load_failed");
          return;
        }
        setProfile(await response.json());
      } finally {
        setLoading(false);
      }
    }

    void loadProfile();
  }, [router]);

  async function logout() {
    setLogoutError(null);
    try {
      const response = await fetch(`${backendBaseUrl}/auth/logout`, {
        method: "POST",
        credentials: "include"
      });
      if (!response.ok) {
        setLogoutError("Backend logout failed. Please try again.");
        return;
      }
      const data = (await response.json()) as { logout_url?: string };
      if (!data.logout_url) {
        setLogoutError("Backend did not return a logout URL.");
        return;
      }
      window.location.href = data.logout_url;
    } catch {
      setLogoutError("Backend logout failed. Please try again.");
    }
  }

  if (loading) {
    return (
      <main>
        <section className="panel">Loading profile...</section>
      </main>
    );
  }

  if (!profile) {
    return null;
  }

  return (
    <main>
      <section className="panel">
        <h1>Profile</h1>
        <div className="profile-grid">
          <div className="profile-row">
            <div className="label">Name</div>
            <div>{profile.name}</div>
          </div>
          <div className="profile-row">
            <div className="label">Email</div>
            <div>{profile.email}</div>
          </div>
          <div className="profile-row">
            <div className="label">Roles</div>
            <div>{profile.roles.join(", ")}</div>
          </div>
        </div>
        <button type="button" className="secondary" onClick={logout}>
          Logout
        </button>
        {logoutError ? <div className="error">{logoutError}</div> : null}
      </section>
    </main>
  );
}

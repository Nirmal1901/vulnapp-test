const API = "";

async function getCsrfToken() {
  const res = await fetch(API + "/api/csrf-token");
  const data = await res.json();
  return data.token;
}

async function register() {
  const body = {
    username: document.getElementById("reg-username").value,
    password: document.getElementById("reg-password").value,
    email: document.getElementById("reg-email").value,
  };
  const csrfToken = await getCsrfToken();
  const res = await fetch(API + "/api/register", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-CSRFToken": csrfToken },
    body: JSON.stringify(body),
  });
  document.getElementById("reg-out").textContent = JSON.stringify(await res.json(), null, 2);
}

async function login() {
  const body = {
    username: document.getElementById("login-username").value,
    password: document.getElementById("login-password").value,
  };
  const csrfToken = await getCsrfToken();
  const res = await fetch(API + "/api/login", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-CSRFToken": csrfToken },
    body: JSON.stringify(body),
  });
  document.getElementById("login-out").textContent = JSON.stringify(await res.json(), null, 2);
}

async function search() {
  const q = document.getElementById("search-q").value;
  const res = await fetch(API + "/api/search?q=" + encodeURIComponent(q));
  document.getElementById("search-out").textContent = JSON.stringify(await res.json(), null, 2);
}

async function postComment() {
  const body = {
    author: document.getElementById("c-author").value,
    body: document.getElementById("c-body").value,
  };
  const csrfToken = await getCsrfToken();
  await fetch(API + "/api/comments/1", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-CSRFToken": csrfToken },
    body: JSON.stringify(body),
  });
  loadComments();
}

async function loadComments() {
  const res = await fetch(API + "/api/comments/1");
  document.getElementById("comments-out").innerHTML = await res.text();
}

async function profile() {
  const id = document.getElementById("profile-id").value;
  const res = await fetch(API + "/api/profile/" + id);
  document.getElementById("profile-out").textContent = JSON.stringify(await res.json(), null, 2);
}

async function ping() {
  const host = document.getElementById("ping-host").value;
  const res = await fetch(API + "/api/ping?host=" + encodeURIComponent(host));
  document.getElementById("ping-out").textContent = JSON.stringify(await res.json(), null, 2);
}

async function download() {
  const file = document.getElementById("dl-file").value;
  const res = await fetch(API + "/api/download?file=" + encodeURIComponent(file));
  document.getElementById("dl-out").textContent = JSON.stringify(await res.json(), null, 2);
}

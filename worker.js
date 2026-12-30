// Betty Blog API Worker — configured by wrangler.toml
const ORIGIN = "https://solacebeautyparlour.github.io";
const REPO = "SolaceBeautyParlour/Betty-Saffo";
const API = "https://api.github.com";
const enc = new TextEncoder();

function json(data, status = 200, origin = ORIGIN) {
  return new Response(JSON.stringify(data), { status, headers: cors(origin, { "Content-Type": "application/json; charset=utf-8" }) });
}
function cors(origin = ORIGIN, extra = {}) {
  return { "Access-Control-Allow-Origin": origin, "Access-Control-Allow-Methods": "GET,POST,PUT,PATCH,DELETE,OPTIONS", "Access-Control-Allow-Headers": "Content-Type,Authorization", "Access-Control-Max-Age": "86400", "Vary": "Origin", ...extra };
}
function slugify(s) { return String(s || "").toLowerCase().normalize("NFKD").replace(/[\u0300-\u036f]/g,"").replace(/[^a-z0-9]+/g,"-").replace(/^-|-$/g,"").slice(0,100) || "story"; }
function b64url(bytes) { let s=""; for (const b of bytes) s+=String.fromCharCode(b); return btoa(s).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,""); }
async function sign(payload, secret) {
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), {name:"HMAC",hash:"SHA-256"}, false, ["sign"]);
  return b64url(new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(payload))));
}
async function makeToken(secret) {
  const payload = b64url(enc.encode(JSON.stringify({ exp: Math.floor(Date.now()/1000)+8*3600, sub:"betty-admin" })));
  return payload + "." + await sign(payload, secret);
}
async function authorized(req, env) {
  const token = (req.headers.get("Authorization") || "").replace(/^Bearer\s+/i,"");
  const [payload, signature] = token.split(".");
  if (!payload || !signature || !env.AUTH_SECRET) return false;
  const expected = await sign(payload, env.AUTH_SECRET);
  if (signature.length !== expected.length) return false;
  let diff=0; for(let i=0;i<signature.length;i++) diff |= signature.charCodeAt(i)^expected.charCodeAt(i);
  if(diff) return false;
  try { return JSON.parse(atob(payload.replace(/-/g,"+").replace(/_/g,"/"))).exp > Date.now()/1000; } catch { return false; }
}
async function github(env, path, options = {}) {
  if (!env.GITHUB_TOKEN) throw new Error("GitHub storage is not configured yet. Add GITHUB_TOKEN as a Worker runtime secret.");
  const r = await fetch(API + path, { ...options, headers: { "Accept":"application/vnd.github+json", "Authorization":"Bearer "+env.GITHUB_TOKEN, "X-GitHub-Api-Version":"2022-11-28", "User-Agent":"Betty-Blog-Media", ...(options.headers||{}) } });
  const data = await r.json().catch(()=>({}));
  if (!r.ok) throw new Error(data.message || "GitHub request failed ("+r.status+")");
  return data;
}
function safeFileName(name) {
  const ext = (name.split(".").pop() || "").toLowerCase();
  const stem = name.replace(/\.[^.]+$/,"").toLowerCase().replace(/[^a-z0-9-]+/g,"-").replace(/^-|-$/g,"").slice(0,70) || "media";
  return stem + "-" + crypto.randomUUID().slice(0,8) + "." + ext;
}
async function handle(req, env) {
  const url = new URL(req.url), path = url.pathname, method = req.method;
  const origin = req.headers.get("Origin") || ORIGIN;
  if (method === "OPTIONS") return new Response(null, {status:204, headers:cors(origin)});
  if (origin !== ORIGIN && origin !== "null") return json({error:"Origin not allowed"},403,ORIGIN);
  try {
    if (path === "/health" && method === "GET") return json({ok:true,service:"betty-blog-api",database:!!env.DB,auth:!!env.ADMIN_PASSWORD && !!env.AUTH_SECRET,media:!!env.GITHUB_TOKEN});
    if (path === "/api/login" && method === "POST") {
      if (!env.ADMIN_PASSWORD || !env.AUTH_SECRET) return json({error:"Admin authentication is not configured. Add ADMIN_PASSWORD and AUTH_SECRET as Worker runtime secrets."},503);
      const body=await req.json();
      if (typeof body.password !== "string" || body.password !== env.ADMIN_PASSWORD) return json({error:"Incorrect password."},401);
      return json({token:await makeToken(env.AUTH_SECRET),expires_in:28800});
    }
    if (path === "/api/posts" && method === "GET") {
      const {results=[]}=await env.DB.prepare("SELECT id,slug,title,excerpt,body,category,tags,cover_url,featured,created_at,published_at FROM posts WHERE status='published' ORDER BY featured DESC, COALESCE(published_at,created_at) DESC").all();
      return json({posts:results});
    }
    if (!(await authorized(req,env))) return json({error:"Please sign in again."},401);
    if (path === "/api/admin/posts" && method === "GET") {
      const {results=[]}=await env.DB.prepare("SELECT * FROM posts ORDER BY updated_at DESC").all(); return json({posts:results});
    }
    if (path === "/api/admin/posts" && method === "POST") {
      const b=await req.json(); if(!b.title?.trim() || !b.body?.trim()) return json({error:"Title and story are required."},400);
      const id=crypto.randomUUID(), base=slugify(b.title), slug=base+"-"+id.slice(0,6), status=b.status==="published"?"published":"draft";
      await env.DB.prepare("INSERT INTO posts (id,slug,title,excerpt,body,category,tags,cover_url,status,featured,published_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)").bind(id,slug,b.title.trim(),b.excerpt||"",b.body,b.category||"Life & moments",b.tags||"",b.cover_url||"",status,b.featured?1:0,status==="published"?new Date().toISOString():null).run();
      return json({ok:true,id,slug},201);
    }
    const postMatch=path.match(/^\/api\/admin\/posts\/([a-f0-9-]+)$/i);
    if(postMatch && method==="PUT") {
      const b=await req.json(); if(!b.title?.trim() || !b.body?.trim()) return json({error:"Title and story are required."},400);
      const status=b.status==="published"?"published":"draft";
      await env.DB.prepare("UPDATE posts SET title=?,excerpt=?,body=?,category=?,tags=?,cover_url=?,status=?,featured=?,updated_at=CURRENT_TIMESTAMP,published_at=CASE WHEN ?='published' THEN COALESCE(published_at,CURRENT_TIMESTAMP) ELSE published_at END WHERE id=?").bind(b.title.trim(),b.excerpt||"",b.body,b.category||"Life & moments",b.tags||"",b.cover_url||"",status,b.featured?1:0,status,postMatch[1]).run();
      return json({ok:true});
    }
    if(postMatch && method==="DELETE") { await env.DB.prepare("DELETE FROM posts WHERE id=?").bind(postMatch[1]).run(); return json({ok:true}); }
    if(path==="/api/comments" && method==="POST") {
      const b=await req.json(); if(b.website) return json({ok:true});
      if(!b.post_id || !b.name?.trim() || !b.body?.trim()) return json({error:"Please complete the required fields."},400);
      const post=await env.DB.prepare("SELECT id FROM posts WHERE id=? AND status='published'").bind(b.post_id).first();
      if(!post) return json({error:"That post could not be found."},404);
      await env.DB.prepare("INSERT INTO comments (id,post_id,name,email,body,status) VALUES (?,?,?,?,?,'pending')").bind(crypto.randomUUID(),b.post_id,b.name.trim().slice(0,100),String(b.email||"").slice(0,200),b.body.trim().slice(0,3000)).run();
      return json({ok:true,message:"Thank you. Your comment is awaiting approval."},201);
    }
    if(path==="/api/admin/comments" && method==="GET") {
      const {results=[]}=await env.DB.prepare("SELECT c.*,p.title AS post_title FROM comments c LEFT JOIN posts p ON p.id=c.post_id ORDER BY c.created_at DESC").all(); return json({comments:results});
    }
    const commentMatch=path.match(/^\/api\/admin\/comments\/([a-f0-9-]+)$/i);
    if(commentMatch && method==="PATCH") {
      const b=await req.json(); const sets=[],vals=[];
      if(["pending","approved","hidden","spam"].includes(b.status)){sets.push("status=?");vals.push(b.status);}
      if(typeof b.reply==="string"){sets.push("reply=?","replied_at=CURRENT_TIMESTAMP");vals.push(b.reply.slice(0,3000));}
      if(!sets.length)return json({error:"No valid comment changes supplied."},400);
      vals.push(commentMatch[1]); await env.DB.prepare("UPDATE comments SET "+sets.join(", ")+" WHERE id=?").bind(...vals).run(); return json({ok:true});
    }
    if(path==="/api/admin/media" && method==="GET") {
      const d=await github(env,"/repos/"+REPO+"/contents/media");
      return json({media:(Array.isArray(d)?d:[]).filter(x=>x.type==="file").map(x=>({name:x.name,path:x.path,sha:x.sha,size:x.size,url:x.download_url||x.html_url})).reverse()});
    }
    if(path==="/api/admin/media" && method==="POST") {
      const form=await req.formData(), file=form.get("file");
      if(!(file instanceof File)) return json({error:"Choose a file first."},400);
      const type=file.type||"", image=/^image\/(jpeg|png|webp|gif)$/.test(type), video=/^video\/(mp4|webm|quicktime)$/.test(type);
      if(!image && !video) return json({error:"Use JPG, PNG, WebP, GIF, MP4, WebM or MOV."},415);
      const limit=image?10*1024*1024:15*1024*1024;
      if(file.size>limit) return json({error:"File is too large. Images: 10 MB max. Videos: 15 MB max."},413);
      const name=safeFileName(file.name), bytes=new Uint8Array(await file.arrayBuffer());
      let binary=""; for(let i=0;i<bytes.length;i+=0x8000) binary+=String.fromCharCode(...bytes.subarray(i,i+0x8000));
      const content=btoa(binary);
      const saved=await github(env,"/repos/"+REPO+"/contents/media/"+encodeURIComponent(name),{method:"PUT",headers:{"Content-Type":"application/json"},body:JSON.stringify({message:"Upload blog media: "+name,content,branch:"main"})});
      return json({ok:true,media:{name,path:saved.content.path,sha:saved.content.sha,size:file.size,url:saved.content.download_url}},201);
    }
    const mediaMatch=path.match(/^\/api\/admin\/media\/(.+)$/);
    if(mediaMatch && method==="DELETE") {
      const p=decodeURIComponent(mediaMatch[1]); if(!p.startsWith("media/") || p.includes("..")) return json({error:"Invalid media path."},400);
      const file=await github(env,"/repos/"+REPO+"/contents/"+p);
      await github(env,"/repos/"+REPO+"/contents/"+p,{method:"DELETE",headers:{"Content-Type":"application/json"},body:JSON.stringify({message:"Delete blog media: "+p,sha:file.sha,branch:"main"})});
      return json({ok:true});
    }
    return json({error:"Not found"},404);
  } catch(e) { return json({error:e.message||"Unexpected server error."},500); }
}
export default { fetch: handle };

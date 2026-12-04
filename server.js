require("dotenv").config();
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const OpenAI = require("openai");
const Razorpay = require("razorpay");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const isProd = process.env.NODE_ENV === "production";
const dataDir = path.resolve("./data");
fs.mkdirSync(dataDir, { recursive: true });
const db = new Database(process.env.DATABASE_FILE || path.join(dataDir, "techtales.sqlite"));
db.pragma("journal_mode = WAL");
db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 email TEXT NOT NULL UNIQUE,
 password_hash TEXT NOT NULL,
 role TEXT NOT NULL DEFAULT 'user',
 plan TEXT NOT NULL DEFAULT 'Free',
 plan_expires_at TEXT,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS saved_items (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 kind TEXT NOT NULL,
 title TEXT NOT NULL,
 content TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS payments (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 user_id INTEGER NOT NULL REFERENCES users(id),
 provider_order_id TEXT NOT NULL UNIQUE,
 provider_payment_id TEXT,
 plan TEXT NOT NULL,
 amount INTEGER NOT NULL,
 status TEXT NOT NULL DEFAULT 'created',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`);
db.pragma("foreign_keys = ON");

app.disable("x-powered-by");
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: false }));
app.use(session({
 store: new SQLiteStore({ db: "sessions.sqlite", dir: dataDir }),
 name: "techtales.sid",
 secret: process.env.SESSION_SECRET || "development-only-change-this-secret-please",
 resave: false,
 saveUninitialized: false,
 cookie: { httpOnly: true, sameSite: "lax", secure: isProd, maxAge: 7 * 24 * 60 * 60 * 1000 }
}));

const authLimiter = rateLimit({ windowMs: 15*60*1000, limit: 15, standardHeaders: "draft-7", legacyHeaders: false });
const aiLimiter = rateLimit({ windowMs: 60*1000, limit: 12, standardHeaders: "draft-7", legacyHeaders: false });
const openai = process.env.OPENAI_API_KEY ? new OpenAI({ apiKey: process.env.OPENAI_API_KEY }) : null;
const razorpay = process.env.RAZORPAY_KEY_ID && process.env.RAZORPAY_KEY_SECRET
 ? new Razorpay({ key_id: process.env.RAZORPAY_KEY_ID, key_secret: process.env.RAZORPAY_KEY_SECRET }) : null;

const plans = {
 Creator: { amount: Number(process.env.CREATOR_PRICE_PAISE || 29900), days: 30 },
 Studio: { amount: Number(process.env.STUDIO_PRICE_PAISE || 79900), days: 30 }
};
const safeUser = u => ({ id:u.id, email:u.email, role:u.role, plan:u.plan, planExpiresAt:u.plan_expires_at, createdAt:u.created_at });
function requireAuth(req,res,next){ if(!req.session.userId) return res.status(401).json({error:"Please sign in first."}); next(); }
function requireAdmin(req,res,next){
 const u=db.prepare("SELECT role FROM users WHERE id=?").get(req.session.userId);
 if(!u || u.role!=="admin") return res.status(403).json({error:"Admin access required."});
 next();
}
function requireSameOrigin(req,res,next){
 const origin=req.get("origin");
 if(origin && process.env.APP_URL && origin !== process.env.APP_URL) return res.status(403).json({error:"Origin not allowed."});
 next();
}
app.use("/api", requireSameOrigin);

app.get("/api/config",(req,res)=>res.json({
 razorpayEnabled:!!razorpay, aiEnabled:!!openai,
 plans:{Free:{price:0},Creator:{price:plans.Creator.amount/100},Studio:{price:plans.Studio.amount/100}}
}));
app.get("/api/me",(req,res)=>{
 if(!req.session.userId) return res.json({user:null});
 const u=db.prepare("SELECT * FROM users WHERE id=?").get(req.session.userId);
 if(!u){req.session.destroy(()=>{});return res.json({user:null});}
 if(u.plan!=="Free" && u.plan_expires_at && new Date(u.plan_expires_at)<new Date()){
   db.prepare("UPDATE users SET plan='Free', plan_expires_at=NULL WHERE id=?").run(u.id);u.plan="Free";u.plan_expires_at=null;
 }
 res.json({user:safeUser(u)});
});
app.post("/api/auth/signup",authLimiter,async(req,res)=>{
 const email=String(req.body.email||"").trim().toLowerCase(), password=String(req.body.password||"");
 if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({error:"Enter a valid email address."});
 if(password.length<10) return res.status(400).json({error:"Password must be at least 10 characters."});
 if(password.length>128) return res.status(400).json({error:"Password is too long."});
 if(db.prepare("SELECT id FROM users WHERE email=?").get(email)) return res.status(409).json({error:"An account with this email already exists."});
 const hash=await bcrypt.hash(password,12);
 const role=email===String(process.env.ADMIN_EMAIL||"").trim().toLowerCase()?"admin":"user";
 const result=db.prepare("INSERT INTO users(email,password_hash,role) VALUES(?,?,?)").run(email,hash,role);
 req.session.userId=result.lastInsertRowid;
 const u=db.prepare("SELECT * FROM users WHERE id=?").get(req.session.userId);
 res.status(201).json({user:safeUser(u)});
});
app.post("/api/auth/login",authLimiter,async(req,res)=>{
 const email=String(req.body.email||"").trim().toLowerCase(), password=String(req.body.password||"");
 const u=db.prepare("SELECT * FROM users WHERE email=?").get(email);
 if(!u || !(await bcrypt.compare(password,u.password_hash))) return res.status(401).json({error:"Email or password is incorrect."});
 req.session.regenerate(err=>{
  if(err)return res.status(500).json({error:"Could not start session."});
  req.session.userId=u.id;res.json({user:safeUser(u)});
 });
});
app.post("/api/auth/logout",requireAuth,(req,res)=>req.session.destroy(()=>{res.clearCookie("techtales.sid");res.json({ok:true});}));

app.post("/api/ai/generate",requireAuth,aiLimiter,async(req,res)=>{
 if(!openai)return res.status(503).json({error:"AI is not configured yet. Add OPENAI_API_KEY to the server .env file."});
 const type=String(req.body.type||"AI prompt").slice(0,80);
 const idea=String(req.body.idea||"").trim().slice(0,5000);
 const style=String(req.body.style||"").slice(0,500);
 const format=String(req.body.format||"").slice(0,100);
 if(idea.length<5)return res.status(400).json({error:"Please describe your idea in at least 5 characters."});
 try{
  const response=await openai.responses.create({
   model:process.env.OPENAI_MODEL||"gpt-4.1-mini",
   instructions:"You are TechTales, a professional creative assistant. Produce useful, specific, original creator outputs. Follow the user's selected output type. Do not claim to generate media files; generate text prompts or plans only.",
   input:`Create a polished ${type}. Idea: ${idea}\nStyle: ${style||"creative and professional"}\nFormat: ${format||"appropriate to the project"}\nInclude a clear final deliverable and practical details.`,
   max_output_tokens:1200
  });
  const textOut=response.output_text||"No output returned.";
  res.json({output:textOut});
 }catch(e){console.error("AI error:",e.message);res.status(502).json({error:"The AI service could not complete this request. Check the server configuration and try again."});}
});

app.get("/api/saved",requireAuth,(req,res)=>{
 const items=db.prepare("SELECT id,kind,title,content,created_at FROM saved_items WHERE user_id=? ORDER BY id DESC LIMIT 100").all(req.session.userId);
 res.json({items});
});
app.post("/api/saved",requireAuth,(req,res)=>{
 const kind=String(req.body.kind||"Prompt").slice(0,40),title=String(req.body.title||"Untitled").slice(0,120),content=String(req.body.content||"").slice(0,12000);
 if(!content.trim())return res.status(400).json({error:"Nothing to save."});
 const r=db.prepare("INSERT INTO saved_items(user_id,kind,title,content) VALUES(?,?,?,?)").run(req.session.userId,kind,title,content);
 res.status(201).json({id:r.lastInsertRowid});
});
app.delete("/api/saved/:id",requireAuth,(req,res)=>{
 db.prepare("DELETE FROM saved_items WHERE id=? AND user_id=?").run(Number(req.params.id),req.session.userId);res.json({ok:true});
});

app.post("/api/billing/order",requireAuth,async(req,res)=>{
 if(!razorpay)return res.status(503).json({error:"Payments are not configured. Add Razorpay test keys to the server .env file."});
 const plan=String(req.body.plan||"");
 if(!plans[plan])return res.status(400).json({error:"Choose a valid paid plan."});
 try{
  const order=await razorpay.orders.create({amount:plans[plan].amount,currency:"INR",receipt:`tt_${req.session.userId}_${Date.now()}`,notes:{userId:String(req.session.userId),plan}});
  db.prepare("INSERT INTO payments(user_id,provider_order_id,plan,amount,status) VALUES(?,?,?,?,?)").run(req.session.userId,order.id,plan,order.amount,"created");
  res.json({orderId:order.id,amount:order.amount,currency:order.currency,keyId:process.env.RAZORPAY_KEY_ID,plan});
 }catch(e){console.error("Razorpay order error:",e.message);res.status(502).json({error:"Could not create payment order."});}
});
app.post("/api/billing/verify",requireAuth,async(req,res)=>{
 const {razorpay_order_id,razorpay_payment_id,razorpay_signature}=req.body||{};
 if(!razorpay_order_id||!razorpay_payment_id||!razorpay_signature)return res.status(400).json({error:"Missing payment verification fields."});
 const payment=db.prepare("SELECT * FROM payments WHERE provider_order_id=? AND user_id=?").get(razorpay_order_id,req.session.userId);
 if(!payment)return res.status(404).json({error:"Payment order not found."});
 const expected=crypto.createHmac("sha256",process.env.RAZORPAY_KEY_SECRET||"").update(`${razorpay_order_id}|${razorpay_payment_id}`).digest("hex");
 if(!crypto.timingSafeEqual(Buffer.from(expected),Buffer.from(String(razorpay_signature))))return res.status(400).json({error:"Payment signature verification failed."});
 const expires=new Date(Date.now()+plans[payment.plan].days*86400000).toISOString();
 const tx=db.transaction(()=>{
  db.prepare("UPDATE payments SET provider_payment_id=?,status='paid' WHERE id=?").run(razorpay_payment_id,payment.id);
  db.prepare("UPDATE users SET plan=?,plan_expires_at=? WHERE id=?").run(payment.plan,expires,req.session.userId);
 });
 tx();
 res.json({ok:true,plan:payment.plan,expiresAt:expires});
});
app.post("/api/billing/webhook",express.raw({type:"application/json"}),(req,res)=>{
 const secret=process.env.RAZORPAY_WEBHOOK_SECRET;
 if(!secret)return res.status(503).send("Webhook not configured");
 const sig=req.get("x-razorpay-signature")||"";
 const expected=crypto.createHmac("sha256",secret).update(req.body).digest("hex");
 if(sig.length!==expected.length||!crypto.timingSafeEqual(Buffer.from(sig),Buffer.from(expected)))return res.status(400).send("Invalid signature");
 let event;try{event=JSON.parse(req.body.toString())}catch{return res.status(400).send("Invalid JSON")}
 // Payment activation is performed only after the authenticated checkout signature is verified.
 // Webhooks are retained for reconciliation; add event-specific idempotent handling before launch.
 console.log("Razorpay webhook received:",event.event);
 res.json({received:true});
});

app.get("/api/admin/overview",requireAuth,requireAdmin,(req,res)=>{
 const users=db.prepare("SELECT id,email,role,plan,plan_expires_at,created_at FROM users ORDER BY id DESC LIMIT 200").all();
 const totals=db.prepare("SELECT COUNT(*) AS users FROM users").get();
 const saved=db.prepare("SELECT COUNT(*) AS saved FROM saved_items").get();
 const payments=db.prepare("SELECT COUNT(*) AS payments, COALESCE(SUM(CASE WHEN status='paid' THEN amount ELSE 0 END),0) AS paid_paise FROM payments").get();
 res.json({totals:{users:totals.users,saved:saved.saved,payments:payments.payments,paidRupees:payments.paid_paise/100},users});
});
app.post("/api/admin/users/:id/plan",requireAuth,requireAdmin,(req,res)=>{
 const plan=String(req.body.plan||"");
 if(!["Free","Creator","Studio"].includes(plan))return res.status(400).json({error:"Invalid plan."});
 const expires=plan==="Free"?null:new Date(Date.now()+30*86400000).toISOString();
 db.prepare("UPDATE users SET plan=?,plan_expires_at=? WHERE id=?").run(plan,expires,Number(req.params.id));
 res.json({ok:true});
});

app.use(express.static(path.join(__dirname,"public")));
app.get("*",(req,res)=>res.sendFile(path.join(__dirname,"public","index.html")));
app.listen(PORT,()=>console.log(`TechTales running at ${process.env.APP_URL||`http://localhost:${PORT}`}`));

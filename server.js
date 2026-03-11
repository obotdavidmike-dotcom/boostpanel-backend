// ════════════════════════════════════════════════════════
//  BOOSTPANEL BACKEND
//  Auth + Payments + JAP API Proxy + Admin
//  Deploy on Railway.app
// ════════════════════════════════════════════════════════
const express = require('express');
const cors    = require('cors');
const bcrypt  = require('bcryptjs');
const jwt     = require('jsonwebtoken');
const { createClient } = require('@supabase/supabase-js');
const Stripe  = require('stripe');
const fetch   = (...args) => import('node-fetch').then(({default:f})=>f(...args));

const app = express();
app.use(cors({ origin: '*' }));
app.use(express.json());

const SUPABASE_URL  = process.env.SUPABASE_URL  || '';
const SUPABASE_KEY  = process.env.SUPABASE_KEY  || '';
const JWT_SECRET    = process.env.JWT_SECRET    || 'boostpanel-secret';
const STRIPE_SECRET = process.env.STRIPE_SECRET || '';
const JAP_KEY       = process.env.JAP_KEY       || '7e33f980636e5ccab975c6eacb2f17da';
const JAP_URL       = 'https://justanotherpanel.com/api/v2';
const ADMIN_KEY     = process.env.ADMIN_KEY     || 'admin123';
const PORT          = process.env.PORT          || 3000;

const supabase = SUPABASE_URL ? createClient(SUPABASE_URL, SUPABASE_KEY) : null;
const stripe   = STRIPE_SECRET ? new Stripe(STRIPE_SECRET) : null;

// ── AUTH MIDDLEWARE ──
function auth(req, res, next) {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Unauthorized' });
  try { req.user = jwt.verify(token, JWT_SECRET); next(); }
  catch { res.status(401).json({ error: 'Invalid token' }); }
}

function adminAuth(req, res, next) {
  const key = req.headers['x-admin-key'];
  if (key !== ADMIN_KEY) return res.status(403).json({ error: 'Forbidden' });
  next();
}

// ── HEALTH ──
app.get('/health', (_, res) => res.json({ status: 'ok', service: 'BoostPanel' }));

// ════════════════════════════════════════════════════════
//  JAP PROXY
// ════════════════════════════════════════════════════════
async function jap(params) {
  params.key = JAP_KEY;
  const body = new URLSearchParams(params);
  const res = await fetch(JAP_URL, { method: 'POST', body });
  return res.json();
}

// Get services (public)
app.get('/services', async (req, res) => {
  try {
    const data = await jap({ action: 'services' });
    res.json(data);
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// Place order (auth required)
app.post('/order', auth, async (req, res) => {
  const { service, link, quantity } = req.body;
  if (!service || !link || !quantity)
    return res.status(400).json({ error: 'service, link and quantity required' });

  // Check user balance
  const { data: user } = await supabase
    .from('bp_users').select('balance').eq('id', req.user.id).single();

  // Get service rate
  const services = await jap({ action: 'services' });
  const svc = Array.isArray(services) ? services.find(s => String(s.service) === String(service)) : null;
  const cost = svc ? (quantity / 1000) * parseFloat(svc.rate) : 0;

  if (user.balance < cost)
    return res.status(400).json({ error: `Insufficient balance. Need $${cost.toFixed(4)}, have $${user.balance.toFixed(4)}` });

  try {
    const result = await jap({ action: 'add', service, link, quantity });
    if (result.order) {
      // Deduct balance
      await supabase.from('bp_users')
        .update({ balance: user.balance - cost })
        .eq('id', req.user.id);

      // Save order to DB
      await supabase.from('bp_orders').insert({
        user_id: req.user.id,
        order_id: result.order,
        service, link, quantity, cost,
        status: 'Pending',
        created_at: new Date().toISOString()
      });

      res.json({ success: true, order: result.order, cost, newBalance: user.balance - cost });
    } else {
      res.status(400).json({ error: result.error || 'Order failed' });
    }
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// Get order status
app.get('/order/:id', auth, async (req, res) => {
  try {
    const result = await jap({ action: 'status', order: req.params.id });
    // Update in DB
    if (result.status) {
      await supabase.from('bp_orders')
        .update({ status: result.status, remains: result.remains })
        .eq('order_id', req.params.id).eq('user_id', req.user.id);
    }
    res.json(result);
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// Get user orders
app.get('/orders', auth, async (req, res) => {
  const { data } = await supabase
    .from('bp_orders').select('*')
    .eq('user_id', req.user.id)
    .order('created_at', { ascending: false });
  res.json({ orders: data || [] });
});

// ════════════════════════════════════════════════════════
//  AUTH
// ════════════════════════════════════════════════════════
app.post('/auth/signup', async (req, res) => {
  const { name, email, password } = req.body;
  if (!name || !email || !password)
    return res.status(400).json({ error: 'All fields required' });
  if (password.length < 6)
    return res.status(400).json({ error: 'Password must be at least 6 characters' });

  try {
    const { data: existing } = await supabase
      .from('bp_users').select('id').eq('email', email).single();
    if (existing) return res.status(400).json({ error: 'Email already registered' });

    const hash = await bcrypt.hash(password, 10);
    let stripeId = null;
    if (stripe) {
      const c = await stripe.customers.create({ email, name });
      stripeId = c.id;
    }

    const { data: user, error } = await supabase.from('bp_users').insert({
      name, email, password_hash: hash,
      balance: 0, stripe_customer_id: stripeId,
      created_at: new Date().toISOString()
    }).select().single();

    if (error) throw error;
    const token = jwt.sign({ id: user.id, email }, JWT_SECRET, { expiresIn: '30d' });
    res.json({ token, user: { id: user.id, name, email, balance: 0 } });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

app.post('/auth/signin', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ error: 'Email and password required' });

  try {
    const { data: user } = await supabase
      .from('bp_users').select('*').eq('email', email).single();
    if (!user) return res.status(401).json({ error: 'Invalid email or password' });

    const match = await bcrypt.compare(password, user.password_hash);
    if (!match) return res.status(401).json({ error: 'Invalid email or password' });

    const token = jwt.sign({ id: user.id, email }, JWT_SECRET, { expiresIn: '30d' });
    res.json({ token, user: { id: user.id, name: user.name, email, balance: user.balance } });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

app.get('/auth/me', auth, async (req, res) => {
  const { data: user } = await supabase
    .from('bp_users').select('id,name,email,balance').eq('id', req.user.id).single();
  res.json({ user });
});

// ════════════════════════════════════════════════════════
//  PAYMENTS (add funds via Stripe)
// ════════════════════════════════════════════════════════
app.post('/payments/checkout', auth, async (req, res) => {
  const { amount, successUrl, cancelUrl } = req.body;
  if (!stripe) return res.status(503).json({ error: 'Payments not configured' });
  if (!amount || amount < 5) return res.status(400).json({ error: 'Minimum deposit is $5' });

  const { data: user } = await supabase
    .from('bp_users').select('stripe_customer_id').eq('id', req.user.id).single();

  try {
    const session = await stripe.checkout.sessions.create({
      customer: user.stripe_customer_id,
      payment_method_types: ['card'],
      mode: 'payment',
      line_items: [{
        price_data: {
          currency: 'usd',
          product_data: { name: `BoostPanel — Add $${amount} to balance` },
          unit_amount: Math.round(amount * 100)
        },
        quantity: 1
      }],
      success_url: successUrl || 'https://your-app.netlify.app?funded=true',
      cancel_url:  cancelUrl  || 'https://your-app.netlify.app',
      metadata: { userId: req.user.id, amount: String(amount) }
    });
    res.json({ url: session.url });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// Stripe webhook — adds funds after payment
app.post('/payments/webhook', express.raw({ type: 'application/json' }), async (req, res) => {
  const sig = req.headers['stripe-signature'];
  let event;
  try {
    event = stripe.webhooks.constructEvent(req.body, sig, process.env.STRIPE_WEBHOOK_SECRET || '');
  } catch(e) {
    // In test mode without webhook secret, just parse the body
    try { event = JSON.parse(req.body); } catch { return res.status(400).send('Webhook error'); }
  }

  if (event.type === 'checkout.session.completed') {
    const { userId, amount } = event.data.object.metadata;
    const { data: user } = await supabase
      .from('bp_users').select('balance').eq('id', userId).single();
    const newBalance = (parseFloat(user.balance) || 0) + parseFloat(amount);
    await supabase.from('bp_users').update({ balance: newBalance }).eq('id', userId);
    // Log transaction
    await supabase.from('bp_transactions').insert({
      user_id: userId, amount: parseFloat(amount),
      type: 'deposit', created_at: new Date().toISOString()
    });
  }
  res.json({ received: true });
});

// ════════════════════════════════════════════════════════
//  ADMIN
// ════════════════════════════════════════════════════════
app.get('/admin/stats', adminAuth, async (req, res) => {
  const { data: users }  = await supabase.from('bp_users').select('id,name,email,balance,created_at');
  const { data: orders } = await supabase.from('bp_orders').select('id,cost,status,created_at');
  const totalRevenue = orders?.reduce((sum, o) => sum + (o.cost || 0), 0) || 0;
  const totalUsers   = users?.length || 0;
  const totalOrders  = orders?.length || 0;
  res.json({ totalUsers, totalOrders, totalRevenue: totalRevenue.toFixed(2), users, orders });
});

app.post('/admin/topup', adminAuth, async (req, res) => {
  const { email, amount } = req.body;
  const { data: user } = await supabase.from('bp_users').select('*').eq('email', email).single();
  if (!user) return res.status(404).json({ error: 'User not found' });
  const newBal = (parseFloat(user.balance) || 0) + parseFloat(amount);
  await supabase.from('bp_users').update({ balance: newBal }).eq('id', user.id);
  res.json({ success: true, newBalance: newBal });
});

app.listen(PORT, () => console.log(`🚀 BoostPanel backend running on port ${PORT}`));

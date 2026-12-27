import 'dotenv/config';
import cors from 'cors';
import express from 'express';
import jwt from 'jsonwebtoken';
import { MongoClient, ObjectId } from 'mongodb';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import Stripe from 'stripe';

const app = express();
const port = process.env.PORT || 5000;
const JWT_SECRET = process.env.JWT_SECRET || 'equiprent_dev_jwt_secret_change_in_prod';
const CLIENT_URL = (process.env.CLIENT_URL || 'http://localhost:3000').replace(/\/$/, '');

// Stripe configuration
const STRIPE_SECRET_KEY = (process.env.STRIPE_SECRET_KEY || '').trim();
const STRIPE_WEBHOOK_SECRET = (process.env.STRIPE_WEBHOOK_SECRET || '').trim();
const STRIPE_DEMO_MODE =
  process.env.STRIPE_DEMO_MODE === 'true' || STRIPE_SECRET_KEY === 'sk_test_demo';
const STRIPE_CURRENCY = (process.env.STRIPE_CURRENCY || 'usd').toLowerCase();
// 1 BDT ≈ 0.0085 USD. Amounts are stored/displayed in BDT and converted for Stripe.
const USD_PER_BDT = Number(process.env.USD_PER_BDT || 0.0085);
const stripe =
  !STRIPE_DEMO_MODE && STRIPE_SECRET_KEY ? new Stripe(STRIPE_SECRET_KEY) : null;

app.use(
  cors({
    origin: [CLIENT_URL, 'http://localhost:3000', 'http://127.0.0.1:3000'],
    credentials: true,
  })
);

// Stripe webhook must receive the raw request body before express.json() parses it.
app.post(
  '/api/payments/webhook',
  express.raw({ type: 'application/json' }),
  async (req, res) => {
    if (!stripe || !STRIPE_WEBHOOK_SECRET) {
      return res.status(400).json({ message: 'Stripe webhook is not configured.' });
    }

    let event;
    try {
      event = stripe.webhooks.constructEvent(
        req.body,
        req.headers['stripe-signature'],
        STRIPE_WEBHOOK_SECRET
      );
    } catch (err) {
      return res.status(400).send(`Webhook Error: ${err.message}`);
    }

    try {
      if (
        event.type === 'checkout.session.completed' ||
        event.type === 'checkout.session.async_payment_succeeded'
      ) {
        const session = event.data.object;
        if (session.payment_status === 'paid') {
          await finalizeCheckoutSession(session);
        }
      }
      res.json({ received: true });
    } catch (err) {
      console.error('Stripe webhook handling error:', err);
      res.status(500).json({ message: 'Webhook handling failed.' });
    }
  }
);

app.use(express.json({ limit: '2mb' }));

const BETTER_AUTH_JWKS_URL = new URL(`${CLIENT_URL}/api/auth/jwks`);
const JWKS = createRemoteJWKSet(BETTER_AUTH_JWKS_URL);

// MongoDB Connection
const mongoUri = process.env.BETTER_AUTH_DB_URL;
if (!mongoUri) {
  console.error('Missing BETTER_AUTH_DB_URL in environment variables.');
}

const client = new MongoClient(mongoUri);
const db = client.db('equipmentRentalDB');

const usersCollection = db.collection('user');
const equipmentsCollection = db.collection('equipment');
const bookingsCollection = db.collection('bookings');
const favoritesCollection = db.collection('favorites');
const paymentsCollection = db.collection('payments');
const contactsCollection = db.collection('contacts');
const sessionsCollection = db.collection('session');

console.log(equipmentsCollection)

async function connectToMongoDB() {
  try {
    await client.connect();
    console.log('Successfully connected to MongoDB!');
  } catch (err) {
    console.error('MongoDB connection error:', err);
  }
}

await connectToMongoDB();

// Helpers
function toObjectId(id) {
  if (!id || typeof id !== 'string') return null;
  return ObjectId.isValid(id) ? new ObjectId(id) : null;
}

function normalizeRole(role) {
  const value = String(role || '').trim().toLowerCase();
  if (value === 'owner') return 'Owner';
  if (value === 'admin') return 'Admin';
  return 'Customer';
}

function parseRoleValue(role) {
  const value = String(role || '').trim().toLowerCase();
  if (value === 'customer') return 'Customer';
  if (value === 'owner') return 'Owner';
  if (value === 'admin') return 'Admin';
  return null;
}

function parseUserStatus(status) {
  const value = String(status || '').trim().toLowerCase();
  if (value === 'active') return 'Active';
  if (value === 'suspended') return 'Suspended';
  return null;
}

function getEquipmentOwnerEmail(equipment) {
  return String(equipment?.ownerEmail || equipment?.owner?.email || '').toLowerCase();
}

function calculateBilling(startDate, endDate, rentalType) {
  const start = new Date(`${startDate}T00:00:00Z`);
  const end = new Date(`${endDate}T00:00:00Z`);
  if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime()) || end < start) {
    return null;
  }

  const totalDays = Math.max(1, Math.floor((end - start) / 86400000) + 1);
  let units = totalDays;
  if (rentalType === 'Weekly') units = Math.max(1, Math.ceil(totalDays / 7));
  if (rentalType === 'Monthly') units = Math.max(1, Math.ceil(totalDays / 30));

  return {
    totalDays,
    units,
    durationLabel: `${totalDays} ${totalDays === 1 ? 'Day' : 'Days'}`,
  };
}

function buildLastSixMonths() {
  const now = new Date();
  const months = [];
  for (let i = 5; i >= 0; i -= 1) {
    const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - i, 1));
    months.push({
      key: `${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, '0')}`,
      month: d.toLocaleString('en-US', { month: 'short', timeZone: 'UTC' }),
    });
  }
  return months;
}

function getMonthKey(value) {
  const d = new Date(value || 0);
  if (Number.isNaN(d.getTime())) return null;
  return `${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, '0')}`;
}

// ==========================================
// Token Verification & Role Middlewares
// ==========================================
async function verifyAuthToken(token) {
  try {
    const { payload } = await jwtVerify(token, JWKS);
    return payload;
  } catch {
    return jwt.verify(token, JWT_SECRET);
  }
}

export const verifyToken = async (req, res, next) => {
  try {
    const authHeader = req.headers.authorization || '';
    const tokenFromHeader = authHeader.startsWith('Bearer ')
      ? authHeader.slice(7).trim()
      : null;
    const token = tokenFromHeader || req.cookies?.token || null;

    if (!token) {
      return res.status(401).json({ message: 'Unauthorized: Missing access token.' });
    }

    const payload = await verifyAuthToken(token);

    const email = (payload.email || '').toLowerCase();
    let dbUser = null;

    if (email) {
      dbUser = await usersCollection.findOne({ email });
    } else if (payload.sub || payload.id) {
      const userId = payload.sub || payload.id;
      const objId = toObjectId(String(userId));
      dbUser = await usersCollection.findOne(
        objId ? { _id: objId } : { id: userId }
      );
    }

    if (!dbUser) {
      return res.status(401).json({ message: 'Unauthorized: User account not found.' });
    }

    if (String(dbUser.status || '').toLowerCase() === 'suspended') {
      return res.status(403).json({
        message: 'Your account has been suspended. Please contact an administrator.',
      });
    }

    req.user = {
      id: payload.sub || payload.id || dbUser._id.toString() || '',
      email: (dbUser.email || email || '').toLowerCase(),
      name: dbUser.name || payload.name || '',
      role: normalizeRole(dbUser.role || payload.role || 'Customer'),
    };

    if (!req.user.email) {
      return res.status(401).json({ message: 'Unauthorized: Token missing user email.' });
    }

    next();
  } catch (err) {
    return res.status(401).json({ message: 'Unauthorized: Invalid or expired token.' });
  }
};

export const verifyRenter = (req, res, next) => {
  if (req.user?.role !== 'Customer') {
    return res.status(403).json({
      message: 'Forbidden: Only Customers (Renters) can access this resource.',
    });
  }
  next();
};

export const verifyOwner = (req, res, next) => {
  if (req.user?.role !== 'Owner') {
    return res.status(403).json({
      message: 'Forbidden: Only Equipment Owners can access this resource.',
    });
  }
  next();
};

export const verifyAdmin = (req, res, next) => {
  if (req.user?.role !== 'Admin') {
    return res.status(403).json({
      message: 'Forbidden: Only Admins can access this resource.',
    });
  }
  next();
};

const verifyOwnerOrAdmin = (req, res, next) => {
  if (!['Owner', 'Admin'].includes(req.user?.role)) {
    return res.status(403).json({
      message: 'Forbidden: Only Equipment Owners or Admins can perform this action.',
    });
  }
  next();
};

// Public endpoints may optionally use an authenticated user (for example, an
// Owner or Admin previewing a Pending/Rejected equipment listing).
async function attachOptionalUser(req, res, next) {
  try {
    const authHeader = req.headers.authorization || '';
    const tokenFromHeader = authHeader.startsWith('Bearer ')
      ? authHeader.slice(7).trim()
      : null;
    const token = tokenFromHeader || req.cookies?.token || null;

    if (token) {
      const payload = await verifyAuthToken(token).catch(() => null);
      const email = String(payload?.email || '').trim().toLowerCase();
      if (email) {
        const dbUser = await usersCollection.findOne({ email });
        if (dbUser && String(dbUser.status || '').toLowerCase() !== 'suspended') {
          req.user = {
            id: payload.sub || payload.id || dbUser._id.toString(),
            email: (dbUser.email || email).toLowerCase(),
            name: dbUser.name || payload.name || '',
            role: normalizeRole(dbUser.role || payload.role || 'Customer'),
          };
        }
      }
    }
  } catch {
    // Invalid or expired optional credentials are treated as anonymous.
  }
  next();
}

// ==========================================
// Root Route
// ==========================================
app.get('/', (req, res) => {
  res.send('Equipment Rental Platform API Server is running!');
});

// ==========================================
// Profile Endpoints (all authenticated roles)
// ==========================================
app.get('/api/users/profile', verifyToken, async (req, res) => {
  try {
    const user = await usersCollection.findOne({ email: req.user.email });
    if (!user) {
      return res.status(404).json({ message: 'User profile not found.' });
    }
    res.json({ data: { ...user, role: normalizeRole(user.role || req.user.role) } });
  } catch (err) {
    res.status(500).json({ message: 'Failed to load profile.' });
  }
});

app.patch('/api/users/profile', verifyToken, async (req, res) => {
  try {
    const { name, image, phone, phoneNumber, address } = req.body || {};
    const finalPhone = phone !== undefined ? phone : phoneNumber;

    const updateDoc = {
      $set: {
        ...(name !== undefined ? { name: String(name).trim() } : {}),
        ...(image !== undefined ? { image: String(image).trim() } : {}),
        ...(finalPhone !== undefined ? { phone: String(finalPhone).trim() } : {}),
        ...(address !== undefined ? { address: String(address).trim() } : {}),
        updatedAt: new Date().toISOString(),
      },
      $setOnInsert: {
        email: req.user.email,
        role: 'Customer',
        createdAt: new Date().toISOString(),
      },
    };

    const result = await usersCollection.findOneAndUpdate(
      { email: req.user.email },
      updateDoc,
      { returnDocument: 'after', upsert: true }
    );

    res.json({ message: 'Profile updated successfully.', data: result });
  } catch (err) {
    res.status(500).json({ message: 'Failed to update profile.' });
  }
});

// ==========================================
// Contact Endpoint
// ==========================================
app.post('/api/contact', async (req, res) => {
  try {
    const { name, email, subject, message } = req.body || {};
    if (!String(name || '').trim() || !String(email || '').trim() || !String(message || '').trim()) {
      return res.status(400).json({ message: 'Name, email, and message are required.' });
    }

    const doc = {
      name: String(name).trim(),
      email: String(email).trim().toLowerCase(),
      subject: String(subject || 'General Inquiry').trim(),
      message: String(message).trim(),
      createdAt: new Date().toISOString(),
    };
    await contactsCollection.insertOne(doc);
    res.status(201).json({ message: 'Message received. Our support team will contact you soon.' });
  } catch (err) {
    res.status(500).json({ message: 'Failed to send message.' });
  }
});

// ==========================================
// Equipment Endpoints
// ==========================================
app.get('/api/equipment/featured', async (req, res) => {
  try {
    const limit = Math.min(20, Math.max(1, Number(req.query.limit) || 6));
    const items = await equipmentsCollection
      .find({ status: 'Approved' })
      .sort({ createdAt: -1 })
      .limit(limit)
      .toArray();
    res.json({ data: items });
  } catch (err) {
    res.status(500).json({ message: 'Failed to fetch featured equipment.' });
  }
});

app.get('/api/equipment', async (req, res) => {
  try {
    const {
      search = '',
      category = '',
      location = '',
      rentalType = '',
      minPrice = '',
      maxPrice = '',
      availability = '',
      sort = 'newest',
      page = '1',
      limit = '9',
    } = req.query;

    const query = { status: 'Approved' };

    if (String(search).trim()) {
      const regex = new RegExp(
        String(search).trim().replace(/[.*+?^${}()|[\]\\]/g, '\\$&'),
        'i'
      );
      query.$or = [
        { name: regex },
        { category: regex },
        { brand: regex },
        { model: regex },
        { location: regex },
      ];
    }

    if (category && category !== 'All') {
      query.category = category;
    }

    if (String(location).trim()) {
      const locationRegex = new RegExp(
        String(location).trim().replace(/[.*+?^${}()|[\]\\]/g, '\\$&'),
        'i'
      );
      query.location = locationRegex;
    }

    if (rentalType && rentalType !== 'All') {
      query.rentalType = rentalType;
    }

    if (minPrice !== '' || maxPrice !== '') {
      query.rentalPrice = {};
      if (minPrice !== '' && !Number.isNaN(Number(minPrice))) {
        query.rentalPrice.$gte = Number(minPrice);
      }
      if (maxPrice !== '' && !Number.isNaN(Number(maxPrice))) {
        query.rentalPrice.$lte = Number(maxPrice);
      }
      if (Object.keys(query.rentalPrice).length === 0) {
        delete query.rentalPrice;
      }
    }

    const availabilityValue = String(availability).trim().toLowerCase();
    if (['available', 'in stock', 'in-stock'].includes(availabilityValue)) {
      query.availableQuantity = { $gt: 0 };
    } else if (
      ['booked', 'booked out', 'booked-out', 'unavailable', 'out of stock'].includes(
        availabilityValue
      )
    ) {
      query.availableQuantity = { $lte: 0 };
    }

    let sortOption = { createdAt: -1 };
    if (sort === 'price_asc') sortOption = { rentalPrice: 1 };
    if (sort === 'price_desc') sortOption = { rentalPrice: -1 };
    if (sort === 'newest') sortOption = { createdAt: -1 };

    const pageNum = Math.max(1, Number(page) || 1);
    const limitNum = Math.min(50, Math.max(1, Number(limit) || 9));
    const skip = (pageNum - 1) * limitNum;

    const totalCount = await equipmentsCollection.countDocuments(query);
    const items = await equipmentsCollection
      .find(query)
      .sort(sortOption)
      .skip(skip)
      .limit(limitNum)
      .toArray();

    res.json({
      data: items,
      pagination: {
        totalCount,
        totalPages: Math.max(1, Math.ceil(totalCount / limitNum)),
        currentPage: pageNum,
        limit: limitNum,
      },
    });
  } catch (err) {
    console.error('GET /api/equipment error:', err);
    res.status(500).json({ message: 'Failed to fetch equipment.' });
  }
});

app.get('/api/equipment/owner', verifyToken, verifyOwner, async (req, res) => {
  try {
    const email = req.user.email;
    const filter = {
      $or: [{ ownerEmail: email }, { 'owner.email': email }],
    };

    const items = await equipmentsCollection.find(filter).sort({ createdAt: -1 }).toArray();
    res.json({ data: items });
  } catch (err) {
    res.status(500).json({ message: 'Failed to fetch owner equipment.' });
  }
});

app.get('/api/equipment/admin/all', verifyToken, verifyAdmin, async (req, res) => {
  try {
    const items = await equipmentsCollection.find({}).sort({ createdAt: -1 }).toArray();
    res.json({ data: items });
  } catch (err) {
    res.status(500).json({ message: 'Failed to fetch all equipment.' });
  }
});

app.get('/api/equipment/:id', attachOptionalUser, async (req, res) => {
  try {
    const oid = toObjectId(req.params.id);
    const item = oid ? await equipmentsCollection.findOne({ _id: oid }) : null;

    if (!item) {
      return res.status(404).json({ message: 'Equipment not found.' });
    }

    const isApproved = item.status === 'Approved';
    const isOwner =
      Boolean(req.user) && getEquipmentOwnerEmail(item) === req.user.email;
    const isAdmin = req.user?.role === 'Admin';

    if (!isApproved && !isOwner && !isAdmin) {
      return res.status(404).json({ message: 'Equipment not found.' });
    }

    res.json({ data: item });
  } catch (err) {
    res.status(500).json({ message: 'Failed to fetch equipment details.' });
  }
});

app.post('/api/equipment', verifyToken, verifyOwner, async (req, res) => {
  try {
    const body = req.body || {};
    if (!body.name || !body.category || !body.location || !body.rentalPrice) {
      return res.status(400).json({ message: 'Required equipment fields are missing.' });
    }

    const ownerEmail = req.user.email;
    const newEquipment = {
      name: String(body.name).trim(),
      description: String(body.description || '').trim(),
      category: String(body.category).trim(),
      location: String(body.location).trim(),
      rentalPrice: Number(body.rentalPrice),
      rentalType: body.rentalType || 'Daily',
      availableQuantity: Math.max(0, Number(body.availableQuantity ?? 1)),
      condition: body.condition || 'Good',
      brand: String(body.brand || '').trim(),
      model: String(body.model || '').trim(),
      image: String(body.image || '').trim(),
      termsAndConditions: String(body.termsAndConditions || '').trim(),
      status: 'Pending',
      ownerEmail,
      owner: {
        name: body.owner?.name || req.user.name || 'Equipment Owner',
        email: ownerEmail,
        phone: body.owner?.phone || '',
      },
      createdAt: new Date().toISOString(),
    };

    const result = await equipmentsCollection.insertOne(newEquipment);
    res.status(201).json({
      message: 'Equipment submitted with Pending status.',
      data: { _id: result.insertedId, ...newEquipment },
    });
  } catch (err) {
    res.status(500).json({ message: 'Failed to create equipment.' });
  }
});

app.patch(
  '/api/equipment/:id',
  verifyToken,
  verifyOwnerOrAdmin,
  async (req, res) => {
    try {
      const oid = toObjectId(req.params.id);
      if (!oid) {
        return res.status(400).json({ message: 'Invalid equipment ID.' });
      }

      const existing = await equipmentsCollection.findOne({ _id: oid });
      if (!existing) {
        return res.status(404).json({ message: 'Equipment not found.' });
      }

      if (
        req.user.role === 'Owner' &&
        getEquipmentOwnerEmail(existing) !== req.user.email
      ) {
        return res.status(403).json({
          message: 'Forbidden: You can only update your own equipment.',
        });
      }

      const allowed = {};
      const fields = [
        'name',
        'description',
        'category',
        'location',
        'rentalPrice',
        'rentalType',
        'availableQuantity',
        'condition',
        'brand',
        'model',
        'image',
        'termsAndConditions',
      ];

      for (const key of fields) {
        if (req.body[key] !== undefined) {
          allowed[key] =
            key === 'rentalPrice' || key === 'availableQuantity'
              ? Number(req.body[key])
              : req.body[key];
        }
      }

      // Only Admins can change the approval status.
      if (
        req.user.role === 'Admin' &&
        req.body.status !== undefined &&
        ['Pending', 'Approved', 'Rejected'].includes(req.body.status)
      ) {
        allowed.status = req.body.status;
      }

      allowed.updatedAt = new Date().toISOString();

      const updated = await equipmentsCollection.findOneAndUpdate(
        { _id: oid },
        { $set: allowed },
        { returnDocument: 'after' }
      );

      res.json({ message: 'Equipment updated.', data: updated });
    } catch (err) {
      res.status(500).json({ message: 'Failed to update equipment.' });
    }
  }
);

app.patch(
  '/api/equipment/:id/status',
  verifyToken,
  verifyAdmin,
  async (req, res) => {
    try {
      const oid = toObjectId(req.params.id);
      const { status } = req.body || {};
      if (!oid || !['Pending', 'Approved', 'Rejected'].includes(status)) {
        return res.status(400).json({ message: 'Invalid ID or status value.' });
      }

      const updated = await equipmentsCollection.findOneAndUpdate(
        { _id: oid },
        { $set: { status, updatedAt: new Date().toISOString() } },
        { returnDocument: 'after' }
      );

      if (!updated) {
        return res.status(404).json({ message: 'Equipment not found.' });
      }

      res.json({ message: `Equipment status updated to ${status}.`, data: updated });
    } catch (err) {
      res.status(500).json({ message: 'Failed to update equipment status.' });
    }
  }
);

app.delete(
  '/api/equipment/:id',
  verifyToken,
  verifyOwnerOrAdmin,
  async (req, res) => {
    try {
      const oid = toObjectId(req.params.id);
      if (!oid) {
        return res.status(400).json({ message: 'Invalid equipment ID.' });
      }

      const existing = await equipmentsCollection.findOne({ _id: oid });
      if (!existing) {
        return res.status(404).json({ message: 'Equipment not found.' });
      }

      if (
        req.user.role === 'Owner' &&
        getEquipmentOwnerEmail(existing) !== req.user.email
      ) {
        return res.status(403).json({
          message: 'Forbidden: You can only delete your own equipment.',
        });
      }

      await equipmentsCollection.deleteOne({ _id: oid });
      res.json({ message: 'Equipment deleted successfully.' });
    } catch (err) {
      res.status(500).json({ message: 'Failed to delete equipment.' });
    }
  }
);

// ==========================================
// Favorites Endpoints (Customer / Renter)
// ==========================================
app.get('/api/favorites', verifyToken, verifyRenter, async (req, res) => {
  try {
    const items = await favoritesCollection
      .find({ userEmail: req.user.email })
      .sort({ createdAt: -1 })
      .toArray();
    res.json({ data: items });
  } catch (err) {
    res.status(500).json({ message: 'Failed to fetch favorites.' });
  }
});

app.post('/api/favorites', verifyToken, verifyRenter, async (req, res) => {
  try {
    const {
      equipmentId,
      equipmentName,
      category,
      location,
      rentalPrice,
      rentalType,
      availableQuantity,
      image,
    } = req.body || {};

    if (!equipmentId) {
      return res.status(400).json({ message: 'equipmentId is required.' });
    }

    const existing = await favoritesCollection.findOne({
      userEmail: req.user.email,
      equipmentId: String(equipmentId),
    });

    if (existing) {
      return res.status(200).json({ message: 'Already in favorites.', data: existing });
    }

    const doc = {
      userEmail: req.user.email,
      equipmentId: String(equipmentId),
      equipmentName: equipmentName || 'Equipment',
      category: category || '',
      location: location || '',
      rentalPrice: Number(rentalPrice || 0),
      rentalType: rentalType || 'Daily',
      availableQuantity: Number(availableQuantity ?? 1),
      image: image || '',
      createdAt: new Date().toISOString(),
    };

    const inserted = await favoritesCollection.insertOne(doc);
    res.status(201).json({ message: 'Added to favorites.', data: { _id: inserted.insertedId, ...doc } });
  } catch (err) {
    res.status(500).json({ message: 'Failed to add favorite.' });
  }
});

app.delete('/api/favorites/:id', verifyToken, verifyRenter, async (req, res) => {
  try {
    const oid = toObjectId(req.params.id);
    const filter = oid
      ? { _id: oid, userEmail: req.user.email }
      : { equipmentId: req.params.id, userEmail: req.user.email };

    const deleted = await favoritesCollection.findOneAndDelete(filter);
    if (!deleted) {
      return res.status(404).json({ message: 'Favorite item not found.' });
    }
    res.json({ message: 'Removed from favorites.' });
  } catch (err) {
    res.status(500).json({ message: 'Failed to remove favorite.' });
  }
});

// ==========================================
// Bookings & Payments Endpoints
// ==========================================

// Finalize a paid Stripe Checkout session: update booking + insert payment record + decrement stock.
async function finalizeCheckoutSession(session) {
  const sessionId = session.id;
  const bookingMetaId = toObjectId(String(session.metadata?.bookingId || ''));
  let booking = bookingMetaId
    ? await bookingsCollection.findOne({ _id: bookingMetaId })
    : null;
  if (!booking) {
    booking = await bookingsCollection.findOne({ stripeSessionId: sessionId });
  }
  if (!booking) {
    return null;
  }

  const existingTxnId =
    typeof session.payment_intent === 'string' && session.payment_intent
      ? session.payment_intent
      : sessionId;

  if (booking.paymentStatus === 'Paid') {
    const existingPayment = await paymentsCollection.findOne({
      $or: [
        { transactionId: booking.transactionId },
        { transactionId: existingTxnId },
        { stripeSessionId: sessionId },
      ],
    });
    return { booking, payment: existingPayment };
  }

  if (session.payment_status !== 'paid') {
    return { booking, payment: null, unpaid: true };
  }

  const paidAt = new Date().toISOString();

  // Atomically claim the booking so webhook + success page can't double-process it.
  const updated = await bookingsCollection.findOneAndUpdate(
    { _id: booking._id, paymentStatus: { $ne: 'Paid' } },
    {
      $set: {
        paymentStatus: 'Paid',
        bookingStatus: 'Confirmed',
        transactionId: existingTxnId,
        stripeSessionId: sessionId,
        paidAt,
        updatedAt: paidAt,
      },
    },
    { returnDocument: 'after' }
  );

  const finalBooking = updated || (await bookingsCollection.findOne({ _id: booking._id }));

  if (updated) {
    const equipmentOid = toObjectId(String(finalBooking.equipmentId || ''));
    if (equipmentOid) {
      const qty = Math.max(0, Number(finalBooking.requiredQuantity || 1));
      await equipmentsCollection.updateOne(
        { _id: equipmentOid },
        [
          {
            $set: {
              availableQuantity: {
                $max: [
                  0,
                  { $subtract: [{ $ifNull: ['$availableQuantity', 0] }, qty] },
                ],
              },
              updatedAt: paidAt,
            },
          },
        ]
      );
    }
  }

  let payment = await paymentsCollection.findOne({
    $or: [{ transactionId: existingTxnId }, { stripeSessionId: sessionId }],
  });

  if (!payment) {
    const paymentDoc = {
      transactionId: existingTxnId,
      stripeSessionId: sessionId,
      paymentIntentId:
        typeof session.payment_intent === 'string' ? session.payment_intent : '',
      bookingId: finalBooking._id.toString(),
      equipmentId: finalBooking.equipmentId || '',
      equipmentName: finalBooking.equipmentName || 'Rented Equipment',
      customerEmail: finalBooking.customerEmail || '',
      ownerEmail: finalBooking.ownerEmail || '',
      amount: Number(finalBooking.totalAmount ?? finalBooking.bookingAmount ?? 0),
      currency: 'BDT',
      stripeAmount: session.amount_total ?? null,
      stripeCurrency: session.currency || STRIPE_CURRENCY,
      paymentStatus: 'Paid',
      paidAt,
      createdAt: paidAt,
    };
    await paymentsCollection.insertOne(paymentDoc);
    payment = paymentDoc;
  }

  return { booking: finalBooking, payment };
}

app.get('/api/bookings/my-rentals', verifyToken, verifyRenter, async (req, res) => {
  try {
    const list = await bookingsCollection
      .find({ customerEmail: req.user.email })
      .sort({ createdAt: -1 })
      .toArray();
    res.json({ data: list });
  } catch (err) {
    res.status(500).json({ message: 'Failed to fetch my rentals.' });
  }
});

app.get('/api/bookings/owner-rentals', verifyToken, verifyOwner, async (req, res) => {
  try {
    const list = await bookingsCollection
      .find({ ownerEmail: req.user.email })
      .sort({ createdAt: -1 })
      .toArray();
    res.json({ data: list });
  } catch (err) {
    res.status(500).json({ message: 'Failed to fetch owner rentals.' });
  }
});

app.get('/api/bookings/admin/all', verifyToken, verifyAdmin, async (req, res) => {
  try {
    const list = await bookingsCollection.find({}).sort({ createdAt: -1 }).toArray();
    res.json({ data: list });
  } catch (err) {
    res.status(500).json({ message: 'Failed to fetch all rentals.' });
  }
});

app.get('/api/bookings/:id', verifyToken, async (req, res) => {
  try {
    const oid = toObjectId(req.params.id);
    if (!oid) {
      return res.status(400).json({ message: 'Invalid booking ID.' });
    }

    const booking = await bookingsCollection.findOne({ _id: oid });
    if (!booking) {
      return res.status(404).json({ message: 'Booking not found.' });
    }

    const isCustomerOwner =
      String(booking.customerEmail || '').toLowerCase() === req.user.email;
    const isEquipmentOwner =
      req.user.role === 'Owner' &&
      String(booking.ownerEmail || '').toLowerCase() === req.user.email;
    const isAdmin = req.user.role === 'Admin';

    if (!isCustomerOwner && !isEquipmentOwner && !isAdmin) {
      return res.status(403).json({
        message: 'Forbidden: You cannot view this booking.',
      });
    }

    res.json({ data: booking });
  } catch (err) {
    res.status(500).json({ message: 'Failed to fetch booking.' });
  }
});

app.post('/api/bookings', verifyToken, verifyRenter, async (req, res) => {
  try {
    const body = req.body || {};
    const { startDate, endDate } = body;

    if (!body.equipmentId || !startDate || !endDate) {
      return res.status(400).json({ message: 'Invalid booking details.' });
    }

    const equipmentOid = toObjectId(String(body.equipmentId));
    const equipment = equipmentOid
      ? await equipmentsCollection.findOne({ _id: equipmentOid })
      : null;
    if (!equipment) {
      return res.status(404).json({ message: 'Equipment not found.' });
    }
    if (equipment.status !== 'Approved') {
      return res.status(400).json({
        message: 'This equipment is not approved for booking yet.',
      });
    }

    const billing = calculateBilling(
      startDate,
      endDate,
      equipment.rentalType || 'Daily'
    );
    if (!billing) {
      return res.status(400).json({
        message: 'Invalid rental dates. End date cannot be before start date.',
      });
    }

    const qty = Math.floor(Number(body.requiredQuantity || 1));
    const available = Number(equipment.availableQuantity ?? 0);
    if (!Number.isFinite(qty) || qty < 1) {
      return res.status(400).json({ message: 'Required quantity must be at least 1.' });
    }
    if (qty > available) {
      return res.status(400).json({
        message: `Insufficient availability. Only ${available} unit(s) of this equipment are available.`,
      });
    }

    const rentalPrice = Number(equipment.rentalPrice || 0);
    const totalAmount = billing.units * rentalPrice * qty;
    if (!(totalAmount > 0)) {
      return res.status(400).json({ message: 'Invalid booking amount.' });
    }

    const now = new Date().toISOString();
    const bookingDoc = {
      equipmentId: String(equipment._id),
      equipmentName: equipment.name || 'Equipment',
      category: equipment.category || '',
      ownerName: equipment.owner?.name || equipment.ownerName || 'Equipment Owner',
      ownerEmail: getEquipmentOwnerEmail(equipment),
      customerName: req.user.name || body.customerName || 'Customer',
      customerEmail: req.user.email,
      contactNumber: body.contactNumber || '',
      deliveryAddress: body.deliveryAddress || '',
      additionalNotes: body.additionalNotes || '',
      startDate,
      endDate,
      rentalType: equipment.rentalType || 'Daily',
      billingUnits: billing.units,
      durationLabel: billing.durationLabel,
      requiredQuantity: qty,
      unitPrice: rentalPrice,
      totalAmount,
      bookingAmount: totalAmount,
      paymentStatus: 'Pending',
      bookingStatus: 'Pending',
      bookingDate: now,
      createdAt: now,
    };

    const result = await bookingsCollection.insertOne(bookingDoc);
    res.status(201).json({
      message: 'Booking created.',
      bookingId: result.insertedId,
      data: { _id: result.insertedId, ...bookingDoc },
    });
  } catch (err) {
    res.status(500).json({ message: 'Failed to create booking.' });
  }
});


app.patch(
  '/api/bookings/:id/status',
  verifyToken,
  verifyOwnerOrAdmin,
  async (req, res) => {
    try {
      const oid = toObjectId(req.params.id);
      const { bookingStatus } = req.body || {};
      const allowedStatuses = ['Pending', 'Confirmed', 'Completed', 'Cancelled'];

      if (!oid || !allowedStatuses.includes(bookingStatus)) {
        return res.status(400).json({ message: 'Invalid booking ID or status.' });
      }

      const booking = await bookingsCollection.findOne({ _id: oid });
      if (!booking) {
        return res.status(404).json({ message: 'Booking not found.' });
      }

      if (
        req.user.role === 'Owner' &&
        String(booking.ownerEmail || '').toLowerCase() !== req.user.email
      ) {
        return res.status(403).json({
          message: 'Forbidden: You can only manage bookings for your own equipment.',
        });
      }

      const updated = await bookingsCollection.findOneAndUpdate(
        { _id: oid },
        { $set: { bookingStatus, updatedAt: new Date().toISOString() } },
        { returnDocument: 'after' }
      );

      res.json({ message: 'Booking status updated.', data: updated });
    } catch (err) {
      res.status(500).json({ message: 'Failed to update booking status.' });
    }
  }
);

// Create or resume a pending booking + Stripe Checkout session. Amount is calculated server-side.
app.post(
  '/api/payments/create-checkout-session',
  verifyToken,
  verifyRenter,
  async (req, res) => {
    try {
      if (!stripe && !STRIPE_DEMO_MODE) {
        return res.status(503).json({
          message:
            'Stripe is not configured on the server. Add STRIPE_SECRET_KEY (or enable STRIPE_DEMO_MODE) to rental-server/.env and restart the API.',
        });
      }

      const body = req.body || {};
      const requestedBookingId = String(body.bookingId || '').trim();
      let existingBooking = null;

      if (requestedBookingId) {
        const existingOid = toObjectId(requestedBookingId);
        existingBooking = existingOid
          ? await bookingsCollection.findOne({ _id: existingOid })
          : null;

        if (!existingBooking) {
          return res.status(404).json({ message: 'Booking not found.' });
        }
        if (
          String(existingBooking.customerEmail || '').toLowerCase() !==
          req.user.email
        ) {
          return res.status(403).json({
            message: 'You can only pay for your own bookings.',
          });
        }
        if (
          ['paid', 'succeeded'].includes(
            String(existingBooking.paymentStatus || '').toLowerCase()
          )
        ) {
          return res.status(400).json({
            message: 'This booking has already been paid.',
          });
        }
        if (
          ['completed', 'rejected'].includes(
            String(existingBooking.bookingStatus || '').toLowerCase()
          )
        ) {
          return res.status(400).json({
            message: 'This booking can no longer be paid.',
          });
        }
      }

      const equipmentId = existingBooking
        ? existingBooking.equipmentId
        : body.equipmentId;
      const equipmentOid = toObjectId(String(equipmentId || ''));
      const equipment = equipmentOid
        ? await equipmentsCollection.findOne({ _id: equipmentOid })
        : null;

      if (!equipment) {
        return res.status(404).json({ message: 'Equipment not found.' });
      }
      if (equipment.status !== 'Approved') {
        return res.status(400).json({
          message: 'This equipment is not approved for booking yet.',
        });
      }

      const startDate = existingBooking
        ? existingBooking.startDate
        : body.startDate;
      const endDate = existingBooking ? existingBooking.endDate : body.endDate;
      const requiredQuantity = existingBooking
        ? existingBooking.requiredQuantity
        : body.requiredQuantity;
      const contactNumber = existingBooking
        ? existingBooking.contactNumber
        : body.contactNumber;
      const deliveryAddress = existingBooking
        ? existingBooking.deliveryAddress
        : body.deliveryAddress;
      const additionalNotes = existingBooking
        ? existingBooking.additionalNotes
        : body.additionalNotes;

      if (!startDate || !endDate) {
        return res.status(400).json({ message: 'Rental start and end dates are required.' });
      }

      const billing = calculateBilling(
        startDate,
        endDate,
        equipment.rentalType || 'Daily'
      );
      if (!billing) {
        return res.status(400).json({
          message: 'Invalid rental dates. End date cannot be before start date.',
        });
      }

      const qty = Math.floor(Number(requiredQuantity || 1));
      const available = Number(equipment.availableQuantity ?? 0);
      if (!Number.isFinite(qty) || qty < 1) {
        return res.status(400).json({ message: 'Required quantity must be at least 1.' });
      }
      if (qty > available) {
        return res.status(400).json({
          message: `Insufficient availability. Only ${available} unit(s) of this equipment are available.`,
        });
      }

      if (!String(contactNumber || '').trim() || !String(deliveryAddress || '').trim()) {
        return res.status(400).json({
          message: 'Contact number and delivery address are required.',
        });
      }

      const rentalPrice = Number(equipment.rentalPrice || 0);
      const totalAmount = billing.units * rentalPrice * qty;
      if (!(totalAmount > 0)) {
        return res.status(400).json({ message: 'Invalid rental amount.' });
      }

      const ownerEmail = getEquipmentOwnerEmail(equipment);
      const ownerName = equipment.owner?.name || equipment.ownerName || 'Equipment Owner';
      const bookingId = existingBooking ? existingBooking._id : new ObjectId();
      const now = new Date().toISOString();

      // Stripe doesn't settle BDT; convert the BDT total into the configured Stripe currency.
      const stripeAmount = Math.max(50, Math.round(totalAmount * USD_PER_BDT * 100));

      let sessionId;
      let checkoutUrl;
      let paymentMode;

      if (STRIPE_DEMO_MODE) {
        // Local demo checkout: no external Stripe request, but the same booking
        // and payment records are written to MongoDB after confirmation.
        sessionId = `demo_${bookingId.toString()}`;
        checkoutUrl = `${CLIENT_URL}/payment/demo-checkout?session_id=${encodeURIComponent(
          sessionId
        )}&bookingId=${encodeURIComponent(bookingId.toString())}`;
        paymentMode = 'demo';
      } else {
        const session = await stripe.checkout.sessions.create({
          mode: 'payment',
          payment_method_types: ['card'],
          customer_email: req.user.email,
          client_reference_id: bookingId.toString(),
          line_items: [
            {
              price_data: {
                currency: STRIPE_CURRENCY,
                product_data: {
                  name: `Rental: ${equipment.name}`,
                  description: `${qty} unit(s) × ${billing.units} ${equipment.rentalType || 'Daily'} (${startDate} to ${endDate})`,
                },
                unit_amount: stripeAmount,
              },
              quantity: 1,
            },
          ],
          metadata: {
            bookingId: bookingId.toString(),
            equipmentId: String(equipment._id),
            customerEmail: req.user.email,
            totalAmount: String(totalAmount),
          },
          success_url: `${CLIENT_URL}/payment/success?session_id={CHECKOUT_SESSION_ID}`,
          cancel_url: `${CLIENT_URL}/payment/cancel?session_id={CHECKOUT_SESSION_ID}&bookingId=${bookingId.toString()}`,
        });
        sessionId = session.id;
        checkoutUrl = session.url;
        paymentMode = 'stripe';
      }

      const bookingFields = {
        equipmentId: String(equipment._id),
        equipmentName: equipment.name || 'Equipment',
        category: equipment.category || '',
        ownerName,
        ownerEmail,
        customerName:
          existingBooking?.customerName ||
          req.user.name ||
          body.customerName ||
          'Customer',
        customerEmail: req.user.email,
        contactNumber: String(contactNumber || '').trim(),
        deliveryAddress: String(deliveryAddress || '').trim(),
        additionalNotes: String(additionalNotes || '').trim(),
        startDate,
        endDate,
        rentalType: equipment.rentalType || 'Daily',
        billingUnits: billing.units,
        durationLabel: billing.durationLabel,
        requiredQuantity: qty,
        unitPrice: rentalPrice,
        totalAmount,
        bookingAmount: totalAmount,
        paymentStatus: 'Pending',
        bookingStatus: 'Pending',
        bookingDate: existingBooking?.bookingDate || now,
        stripeSessionId: sessionId,
        paymentMode,
        updatedAt: now,
      };

      if (existingBooking) {
        await bookingsCollection.updateOne(
          { _id: existingBooking._id },
          { $set: bookingFields }
        );
      } else {
        await bookingsCollection.insertOne({
          _id: bookingId,
          ...bookingFields,
          createdAt: now,
        });
      }

      res.status(201).json({
        message: existingBooking
          ? 'Checkout session resumed for your unpaid booking.'
          : STRIPE_DEMO_MODE
          ? 'Demo checkout session created.'
          : 'Stripe Checkout session created.',
        url: checkoutUrl,
        sessionId,
        bookingId: bookingId.toString(),
        totalAmount,
        billingUnits: billing.units,
        durationLabel: billing.durationLabel,
        stripeAmount,
        stripeCurrency: STRIPE_CURRENCY,
        paymentMode,
        resumed: Boolean(existingBooking),
      });
    } catch (err) {
      console.error('Create checkout session error:', err);
      const message =
        err?.type === 'StripeAuthenticationError'
          ? 'Stripe authentication failed. Check STRIPE_SECRET_KEY.'
          : err?.message || 'Failed to create Stripe Checkout session.';
      res.status(500).json({ message });
    }
  }
);

// Verify a Stripe Checkout session after payment and finalize the booking + payment record.
app.post('/api/payments/confirm', verifyToken, async (req, res) => {
  try {
    const { sessionId } = req.body || {};
    if (!sessionId) {
      return res.status(400).json({ message: 'sessionId is required.' });
    }

    const normalizedSessionId = String(sessionId).trim();
    const isDemoSession = normalizedSessionId.startsWith('demo_');
    let result = null;

    if (isDemoSession) {
      if (!STRIPE_DEMO_MODE) {
        return res.status(400).json({
          message: 'Demo payments are disabled on this server.',
        });
      }

      const booking = await bookingsCollection.findOne({
        stripeSessionId: normalizedSessionId,
      });
      if (!booking) {
        return res.status(404).json({
          message: 'No booking record was found for this payment session.',
        });
      }

      if (
        String(booking.customerEmail || '').toLowerCase() !== req.user.email &&
        req.user.role !== 'Admin'
      ) {
        return res.status(403).json({
          message: 'This payment session does not belong to your account.',
        });
      }

      const demoSession = {
        id: normalizedSessionId,
        payment_status: 'paid',
        payment_intent: `demo_pi_${normalizedSessionId}`,
        amount_total: Math.max(
          50,
          Math.round(
            Number(booking.totalAmount ?? booking.bookingAmount ?? 0) *
              USD_PER_BDT *
              100
          )
        ),
        currency: STRIPE_CURRENCY,
        metadata: { bookingId: String(booking._id) },
      };

      result = await finalizeCheckoutSession(demoSession);
    } else {
      if (!stripe) {
        return res.status(503).json({
          message: 'Stripe is not configured on the server.',
        });
      }

      const session = await stripe.checkout.sessions.retrieve(normalizedSessionId);

      if (session.payment_status !== 'paid') {
        return res.status(400).json({
          message: 'Payment has not been completed for this checkout session.',
          paymentStatus: session.payment_status,
        });
      }

      const bookingMetaId = toObjectId(String(session.metadata?.bookingId || ''));
      const booking = bookingMetaId
        ? await bookingsCollection.findOne({ _id: bookingMetaId })
        : await bookingsCollection.findOne({ stripeSessionId: normalizedSessionId });

      if (!booking) {
        return res.status(404).json({
          message: 'No booking record was found for this payment session.',
        });
      }

      if (
        String(booking.customerEmail || '').toLowerCase() !== req.user.email &&
        req.user.role !== 'Admin'
      ) {
        return res.status(403).json({
          message: 'This payment session does not belong to your account.',
        });
      }

      result = await finalizeCheckoutSession(session);
    }

    if (!result) {
      return res.status(404).json({
        message: 'No booking record was found for this payment session.',
      });
    }

    const { booking: finalBooking, payment } = result;
    res.json({
      message: 'Payment confirmed and booking recorded.',
      data: {
        ...finalBooking,
        transactionId: payment?.transactionId || finalBooking.transactionId,
        totalAmount: Number(finalBooking.totalAmount ?? finalBooking.bookingAmount ?? 0),
        paymentStatus: 'Paid',
        bookingStatus: finalBooking.bookingStatus || 'Confirmed',
        payment,
      },
    });
  } catch (err) {
    console.error('Payment confirm error:', err);
    res.status(500).json({ message: err?.message || 'Failed to confirm payment.' });
  }
});

// Mark a pending (unpaid) booking as cancelled when the customer abandons Stripe Checkout.
app.post('/api/payments/cancel-session', verifyToken, async (req, res) => {
  try {
    const { sessionId } = req.body || {};
    if (!sessionId) {
      return res.status(400).json({ message: 'sessionId is required.' });
    }

    const booking = await bookingsCollection.findOne({ stripeSessionId: sessionId });
    if (!booking) {
      return res.json({ message: 'No pending booking found for this session.' });
    }

    if (
      String(booking.customerEmail || '').toLowerCase() !== req.user.email &&
      req.user.role !== 'Admin'
    ) {
      return res.status(403).json({ message: 'This session does not belong to your account.' });
    }

    if (booking.paymentStatus !== 'Paid' && booking.bookingStatus === 'Pending') {
      await bookingsCollection.updateOne(
        { _id: booking._id },
        {
          $set: {
            bookingStatus: 'Cancelled',
            paymentStatus: 'Cancelled',
            updatedAt: new Date().toISOString(),
          },
        }
      );
    }

    res.json({ message: 'Pending booking cancelled.' });
  } catch (err) {
    res.status(500).json({ message: 'Failed to cancel pending booking.' });
  }
});

// ==========================================
// Users Endpoints (Admin)
// ==========================================
app.get('/api/users', verifyToken, verifyAdmin, async (req, res) => {
  try {
    const users = await usersCollection.find({}).sort({ createdAt: -1 }).toArray();
    res.json({
      data: users.map((u) => ({ ...u, role: normalizeRole(u.role) })),
    });
  } catch (err) {
    res.status(500).json({ message: 'Failed to fetch users.' });
  }
});

app.patch('/api/users/:id/role', verifyToken, verifyAdmin, async (req, res) => {
  try {
    const oid = toObjectId(req.params.id);
    const normalizedRole = parseRoleValue(req.body?.role);
    if (!oid || !normalizedRole) {
      return res.status(400).json({ message: 'Invalid user ID or role.' });
    }

    const target = await usersCollection.findOne({ _id: oid });
    if (!target) {
      return res.status(404).json({ message: 'User not found.' });
    }
    if (
      String(target.email || '').toLowerCase() === req.user.email &&
      normalizedRole !== 'Admin'
    ) {
      return res.status(400).json({
        message: 'You cannot change your own Admin role.',
      });
    }

    const updated = await usersCollection.findOneAndUpdate(
      { _id: oid },
      { $set: { role: normalizedRole, updatedAt: new Date().toISOString() } },
      { returnDocument: 'after' }
    );

    res.json({
      message: `User role updated to ${normalizedRole}.`,
      data: updated,
    });
  } catch (err) {
    res.status(500).json({ message: 'Failed to update user role.' });
  }
});

app.patch('/api/users/:id', verifyToken, verifyAdmin, async (req, res) => {
  try {
    const oid = toObjectId(req.params.id);
    if (!oid) {
      return res.status(400).json({ message: 'Invalid user ID.' });
    }

    const target = await usersCollection.findOne({ _id: oid });
    if (!target) {
      return res.status(404).json({ message: 'User not found.' });
    }

    const isSelf =
      String(target.email || '').toLowerCase() === req.user.email;

    const updateFields = { updatedAt: new Date().toISOString() };
    if (req.body?.role !== undefined) {
      const normalizedRole = parseRoleValue(req.body.role);
      if (!normalizedRole) {
        return res.status(400).json({ message: 'Invalid role value.' });
      }
      if (isSelf && normalizedRole !== 'Admin') {
        return res.status(400).json({ message: 'You cannot change your own Admin role.' });
      }
      updateFields.role = normalizedRole;
    }
    if (req.body?.status !== undefined) {
      const normalizedStatus = parseUserStatus(req.body.status);
      if (!normalizedStatus) {
        return res.status(400).json({ message: 'Invalid status value.' });
      }
      if (isSelf && normalizedStatus === 'Suspended') {
        return res.status(400).json({ message: 'You cannot suspend your own Admin account.' });
      }
      updateFields.status = normalizedStatus;
    }

    const updated = await usersCollection.findOneAndUpdate(
      { _id: oid },
      { $set: updateFields },
      { returnDocument: 'after' }
    );

    if (updateFields.status === 'Suspended') {
      await sessionsCollection.deleteMany({ userId: oid });
    }

    res.json({ message: 'User updated.', data: updated });
  } catch (err) {
    res.status(500).json({ message: 'Failed to update user.' });
  }
});

// ==========================================
// Analytics Endpoints
// ==========================================
app.get('/api/analytics/admin', verifyToken, verifyAdmin, async (req, res) => {
  try {
    const [totalUsers, totalEquipment, totalBookings, pendingApprovals, completedRentals, allBookings, paidPayments] =
      await Promise.all([
        usersCollection.countDocuments({}),
        equipmentsCollection.countDocuments({}),
        bookingsCollection.countDocuments({}),
        equipmentsCollection.countDocuments({ status: 'Pending' }),
        bookingsCollection.countDocuments({ bookingStatus: 'Completed' }),
        bookingsCollection.find({}).toArray(),
        paymentsCollection
          .find({ paymentStatus: { $in: ['Paid', 'Succeeded', 'paid', 'succeeded'] } })
          .toArray(),
      ]);

    const paidBookings = allBookings.filter((b) =>
      ['paid', 'succeeded'].includes(String(b.paymentStatus).toLowerCase())
    );
    const totalRevenue = paidPayments.length
      ? paidPayments.reduce((sum, p) => sum + Number(p.amount ?? 0), 0)
      : paidBookings.reduce(
          (sum, b) => sum + Number(b.totalAmount ?? b.bookingAmount ?? 0),
          0
        );

    const months = buildLastSixMonths();
    const monthlyMap = new Map(
      months.map(({ key, month }) => [key, { month, bookings: 0, revenue: 0 }])
    );

    for (const booking of allBookings) {
      if (String(booking.bookingStatus).toLowerCase() === 'cancelled') continue;
      const key = getMonthKey(booking.createdAt || booking.bookingDate || booking.paidAt);
      if (!key || !monthlyMap.has(key)) continue;
      const entry = monthlyMap.get(key);
      entry.bookings += 1;
      if (['paid', 'succeeded'].includes(String(booking.paymentStatus).toLowerCase())) {
        entry.revenue += Number(booking.totalAmount ?? booking.bookingAmount ?? 0);
      }
    }

    res.json({
      totalUsers,
      totalEquipment,
      totalBookings,
      pendingApprovals,
      completedRentals,
      totalRevenue,
      monthlyBookings: months.map(({ key }) => monthlyMap.get(key)),
    });
  } catch (err) {
    console.error('Admin analytics error:', err);
    res.status(500).json({ message: 'Failed to load admin analytics.' });
  }
});

app.get('/api/analytics/owner', verifyToken, verifyOwner, async (req, res) => {
  try {
    const email = req.user.email;
    const ownerFilter = { $or: [{ ownerEmail: email }, { 'owner.email': email }] };

    const [totalListedEquipment, ownerBookings, ownerEquipment] = await Promise.all([
      equipmentsCollection.countDocuments(ownerFilter),
      bookingsCollection.find({ ownerEmail: email }).toArray(),
      equipmentsCollection.find(ownerFilter, { projection: { _id: 1 } }).toArray(),
    ]);

    const ownerEquipmentIds = ownerEquipment.map((eq) => String(eq._id));
    const allOwnerBookings = ownerBookings.length
      ? ownerBookings
      : ownerEquipmentIds.length
      ? await bookingsCollection
          .find({ equipmentId: { $in: ownerEquipmentIds } })
          .toArray()
      : [];

    const completedRentals = allOwnerBookings.filter(
      (b) => String(b.bookingStatus).toLowerCase() === 'completed'
    ).length;

    const isPaid = (b) =>
      ['paid', 'succeeded'].includes(String(b.paymentStatus).toLowerCase());

    const totalEarnings = allOwnerBookings
      .filter(isPaid)
      .reduce((sum, b) => sum + Number(b.bookingAmount ?? b.totalAmount ?? 0), 0);

    const months = buildLastSixMonths();
    const monthlyMap = new Map(
      months.map(({ key, month }) => [key, { month, rentals: 0, earnings: 0 }])
    );

    for (const booking of allOwnerBookings) {
      if (String(booking.bookingStatus).toLowerCase() === 'cancelled') continue;
      const key = getMonthKey(booking.createdAt || booking.bookingDate || booking.paidAt);
      if (!key || !monthlyMap.has(key)) continue;
      const entry = monthlyMap.get(key);
      entry.rentals += 1;
      if (isPaid(booking)) {
        entry.earnings += Number(booking.bookingAmount ?? booking.totalAmount ?? 0);
      }
    }

    const monthlyEarnings = months.map(({ key }) => monthlyMap.get(key));
    const thisMonthKey = getMonthKey(new Date());
    const thisMonthEarnings =
      monthlyMap.get(thisMonthKey)?.earnings ?? 0;

    res.json({
      totalListedEquipment,
      completedRentals,
      totalEarnings,
      totalBookings: allOwnerBookings.length,
      thisMonthEarnings,
      monthlyEarnings,
    });
  } catch (err) {
    console.error('Owner analytics error:', err);
    res.status(500).json({ message: 'Failed to load owner analytics.' });
  }
});

app.get('/api/analytics/customer', verifyToken, verifyRenter, async (req, res) => {
  try {
    const email = req.user.email;
    const [bookings, totalFavorites] = await Promise.all([
      bookingsCollection.find({ customerEmail: email }).toArray(),
      favoritesCollection.countDocuments({ userEmail: email }),
    ]);

    const completedRentals = bookings.filter(
      (b) => String(b.bookingStatus).toLowerCase() === 'completed'
    ).length;
    const totalSpent = bookings
      .filter((b) =>
        ['paid', 'succeeded'].includes(String(b.paymentStatus).toLowerCase())
      )
      .reduce((sum, b) => sum + Number(b.totalAmount ?? b.bookingAmount ?? 0), 0);

    const months = buildLastSixMonths();
    const monthlyBookings = months.map(({ month }) => ({ month, bookings: 0 }));
    const monthIndex = new Map(months.map(({ key }, idx) => [key, idx]));
    for (const booking of bookings) {
      if (String(booking.bookingStatus).toLowerCase() === 'cancelled') continue;
      const key = getMonthKey(booking.createdAt || booking.bookingDate);
      if (!key || !monthIndex.has(key)) continue;
      monthlyBookings[monthIndex.get(key)].bookings += 1;
    }

    res.json({
      totalRentals: bookings.length,
      totalFavorites,
      completedRentals,
      totalSpent,
      monthlyBookings,
    });
  } catch (err) {
    res.status(500).json({ message: 'Failed to load customer analytics.' });
  }
});

app.listen(port, () => {
  console.log(`Server listening on port ${port}`);
});

export default app;

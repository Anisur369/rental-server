import 'dotenv/config';
import cors from 'cors';
import express from 'express';
import { MongoClient, ObjectId } from 'mongodb';
const port = process.env.PORT || 5000;
const app = express();

app.use(express.json());
app.use(cors());

const client = new MongoClient(process.env.BETTER_AUTH_DB_URL);

export async function connectToMongoDB() {
  try {
    await client.connect();
    console.log("You successfully connected to MongoDB!");
    return client;
  } catch (err) {
    console.dir(err);
  }
}

const mongoClient = await connectToMongoDB();
const db = mongoClient.db('equipmentRentalDB');

const equipmentsCollection = db.collection('equipment');
const favoritesCollection = db.collection('favorites');
const paymentsCollection = db.collection('payments');
const bookingsCollection = db.collection('bookings');
const usersCollection = db.collection('user');

app.get("/",(req,res)=>{
    console.log("hello world")
    res.send("hello world")
});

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

app.listen(port, () => {
  console.log(`Server listening on port ${port}`);
});

export default app;
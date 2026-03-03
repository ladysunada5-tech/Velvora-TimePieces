import express from "express";
import { createServer as createViteServer } from "vite";
import path from "path";
import { fileURLToPath } from "url";
import Database from "better-sqlite3";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import dotenv from "dotenv";

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const db = new Database("velvora.db");

// Initialize Database
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    role TEXT DEFAULT 'user'
  );

  CREATE TABLE IF NOT EXISTS products (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    description TEXT,
    price REAL NOT NULL,
    images TEXT, -- JSON array
    strapType TEXT,
    color TEXT,
    stock INTEGER DEFAULT 10,
    category TEXT DEFAULT 'Watch'
  );

  CREATE TABLE IF NOT EXISTS orders (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    userId INTEGER,
    items TEXT, -- JSON array
    total REAL,
    status TEXT DEFAULT 'pending',
    createdAt DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(userId) REFERENCES users(id)
  );
`);

// Seed Admin if not exists
const adminEmail = "admin@velvora.com";
const existingAdmin = db.prepare("SELECT * FROM users WHERE email = ?").get(adminEmail);
if (!existingAdmin) {
  const hashedPassword = bcrypt.hashSync("admin123", 10);
  db.prepare("INSERT INTO users (name, email, password, role) VALUES (?, ?, ?, ?)").run(
    "Velvora Admin",
    adminEmail,
    hashedPassword,
    "admin"
  );
}

// Seed some products if empty
const productCount = db.prepare("SELECT COUNT(*) as count FROM products").get() as { count: number };
if (productCount.count === 0) {
  const products = [
    {
      name: "The Obsidian Minimalist",
      description: "A sleek, matte black timepiece with a genuine leather strap. Perfect for the modern professional.",
      price: 249.00,
      images: JSON.stringify(["https://images.unsplash.com/photo-1523275335684-37898b6baf30?auto=format&fit=crop&q=80&w=800"]),
      strapType: "Leather",
      color: "Black",
      stock: 15
    },
    {
      name: "Golden Hour Classic",
      description: "Elegance redefined. 18k gold-plated case with a minimalist white dial and mesh gold strap.",
      price: 389.00,
      images: JSON.stringify(["https://images.unsplash.com/photo-1542496658-e33a6d0d50f6?auto=format&fit=crop&q=80&w=800"]),
      strapType: "Metal",
      color: "Gold",
      stock: 10
    },
    {
      name: "Silver Zenith",
      description: "Brushed stainless steel with a deep navy dial. A versatile piece for any occasion.",
      price: 299.00,
      images: JSON.stringify(["https://images.unsplash.com/photo-1524592094714-0f0654e20314?auto=format&fit=crop&q=80&w=800"]),
      strapType: "Metal",
      color: "Silver",
      stock: 20
    },
    {
      name: "Rosewood Heritage",
      description: "Warm rose gold accents paired with a rich brown mahogany leather strap.",
      price: 315.00,
      images: JSON.stringify(["https://images.unsplash.com/photo-1522312346375-d1a52e2b99b3?auto=format&fit=crop&q=80&w=800"]),
      strapType: "Leather",
      color: "Rose Gold",
      stock: 8
    }
  ];

  const insertProduct = db.prepare(`
    INSERT INTO products (name, description, price, images, strapType, color, stock)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `);

  products.forEach(p => {
    insertProduct.run(p.name, p.description, p.price, p.images, p.strapType, p.color, p.stock);
  });
}

async function startServer() {
  const app = express();
  const PORT = 3000;
  const JWT_SECRET = process.env.JWT_SECRET || "velvora-secret-key-2025";

  app.use(express.json());

  // Auth Middleware
  const authenticate = (req: any, res: any, next: any) => {
    const token = req.headers.authorization?.split(" ")[1];
    if (!token) return res.status(401).json({ error: "Unauthorized" });
    try {
      const decoded = jwt.verify(token, JWT_SECRET);
      req.user = decoded;
      next();
    } catch (err) {
      res.status(401).json({ error: "Invalid token" });
    }
  };

  const isAdmin = (req: any, res: any, next: any) => {
    if (req.user?.role !== "admin") return res.status(403).json({ error: "Forbidden" });
    next();
  };

  // --- API ROUTES ---

  // Auth
  app.post("/api/auth/register", (req, res) => {
    const { name, email, password } = req.body;
    const hashedPassword = bcrypt.hashSync(password, 10);
    try {
      const result = db.prepare("INSERT INTO users (name, email, password) VALUES (?, ?, ?)").run(name, email, hashedPassword);
      const token = jwt.sign({ id: result.lastInsertRowid, email, role: "user" }, JWT_SECRET);
      res.json({ token, user: { id: result.lastInsertRowid, name, email, role: "user" } });
    } catch (err) {
      res.status(400).json({ error: "Email already exists" });
    }
  });

  app.post("/api/auth/login", (req, res) => {
    const { email, password } = req.body;
    const user = db.prepare("SELECT * FROM users WHERE email = ?").get(email) as any;
    if (user && bcrypt.compareSync(password, user.password)) {
      const token = jwt.sign({ id: user.id, email: user.email, role: user.role }, JWT_SECRET);
      res.json({ token, user: { id: user.id, name: user.name, email: user.email, role: user.role } });
    } else {
      res.status(401).json({ error: "Invalid credentials" });
    }
  });

  app.get("/api/auth/me", authenticate, (req: any, res) => {
    const user = db.prepare("SELECT id, name, email, role FROM users WHERE id = ?").get(req.user.id);
    res.json(user);
  });

  // Products
  app.get("/api/products", (req, res) => {
    const products = db.prepare("SELECT * FROM products").all();
    res.json(products.map((p: any) => ({ ...p, images: JSON.parse(p.images) })));
  });

  app.get("/api/products/:id", (req, res) => {
    const product = db.prepare("SELECT * FROM products WHERE id = ?").get(req.params.id) as any;
    if (product) {
      res.json({ ...product, images: JSON.parse(product.images) });
    } else {
      res.status(404).json({ error: "Product not found" });
    }
  });

  // Admin Product Management
  app.post("/api/admin/products", authenticate, isAdmin, (req, res) => {
    const { name, description, price, images, strapType, color, stock } = req.body;
    const result = db.prepare(`
      INSERT INTO products (name, description, price, images, strapType, color, stock)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `).run(name, description, price, JSON.stringify(images), strapType, color, stock);
    res.json({ id: result.lastInsertRowid });
  });

  app.put("/api/admin/products/:id", authenticate, isAdmin, (req, res) => {
    const { name, description, price, images, strapType, color, stock } = req.body;
    db.prepare(`
      UPDATE products SET name = ?, description = ?, price = ?, images = ?, strapType = ?, color = ?, stock = ?
      WHERE id = ?
    `).run(name, description, price, JSON.stringify(images), strapType, color, stock, req.params.id);
    res.json({ success: true });
  });

  app.delete("/api/admin/products/:id", authenticate, isAdmin, (req, res) => {
    db.prepare("DELETE FROM products WHERE id = ?").run(req.params.id);
    res.json({ success: true });
  });

  // Orders
  app.post("/api/orders", authenticate, (req: any, res) => {
    const { items, total } = req.body;
    const result = db.prepare("INSERT INTO orders (userId, items, total) VALUES (?, ?, ?)").run(
      req.user.id,
      JSON.stringify(items),
      total
    );
    res.json({ id: result.lastInsertRowid });
  });

  app.get("/api/orders/my", authenticate, (req: any, res) => {
    const orders = db.prepare("SELECT * FROM orders WHERE userId = ? ORDER BY createdAt DESC").all(req.user.id);
    res.json(orders.map((o: any) => ({ ...o, items: JSON.parse(o.items) })));
  });

  // Admin Stats
  app.get("/api/admin/stats", authenticate, isAdmin, (req, res) => {
    const totalRevenue = db.prepare("SELECT SUM(total) as total FROM orders WHERE status = 'delivered'").get() as any;
    const totalOrders = db.prepare("SELECT COUNT(*) as count FROM orders").get() as any;
    const totalUsers = db.prepare("SELECT COUNT(*) as count FROM users").get() as any;
    const totalProducts = db.prepare("SELECT COUNT(*) as count FROM products").get() as any;
    
    const recentOrders = db.prepare(`
      SELECT o.*, u.name as userName 
      FROM orders o 
      JOIN users u ON o.userId = u.id 
      ORDER BY o.createdAt DESC LIMIT 5
    `).all();

    res.json({
      revenue: totalRevenue.total || 0,
      orders: totalOrders.count,
      users: totalUsers.count,
      products: totalProducts.count,
      recentOrders: recentOrders.map((o: any) => ({ ...o, items: JSON.parse(o.items) }))
    });
  });

  app.get("/api/admin/orders", authenticate, isAdmin, (req, res) => {
    const orders = db.prepare(`
      SELECT o.*, u.name as userName, u.email as userEmail
      FROM orders o
      JOIN users u ON o.userId = u.id
      ORDER BY o.createdAt DESC
    `).all();
    res.json(orders.map((o: any) => ({ ...o, items: JSON.parse(o.items) })));
  });

  app.patch("/api/admin/orders/:id/status", authenticate, isAdmin, (req, res) => {
    const { status } = req.body;
    db.prepare("UPDATE orders SET status = ? WHERE id = ?").run(status, req.params.id);
    res.json({ success: true });
  });

  // --- VITE MIDDLEWARE ---
  if (process.env.NODE_ENV !== "production") {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    app.use(express.static(path.join(__dirname, "dist")));
    app.get("*", (req, res) => {
      res.sendFile(path.join(__dirname, "dist", "index.html"));
    });
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`Velvora Server running on http://localhost:${PORT}`);
  });
}

startServer();

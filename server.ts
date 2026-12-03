import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import "dotenv/config";
import express from "express";
import type { Request, Response } from "express";
import { requireAdmin, requireAuth, signToken } from "./server/auth.ts";
import type { AuthenticatedRequest } from "./server/auth.ts";
import { db, hashPassword, initDatabase, verifyPassword } from "./server/db.ts";

initDatabase();

const app = express();
app.use(express.json({ limit: "8mb" }));

const uploadsDir = path.resolve(process.cwd(), "uploads");
if (!fs.existsSync(uploadsDir)) {
  fs.mkdirSync(uploadsDir, { recursive: true });
}

app.use("/src/assets", express.static(path.resolve(process.cwd(), "src", "assets")));
app.use("/uploads", express.static(uploadsDir));

// ---------------------------------------------------------------------------
// Secure Image Upload Helper (validates base64 image & size <= 5MB)
// ---------------------------------------------------------------------------
function saveUploadedImage(dataUrl: string): string {
  const match = /^data:(image\/(?:png|jpeg|jpg|webp));base64,([A-Za-z0-9+/=]+)$/.exec(dataUrl.trim());
  if (!match) {
    throw new Error("Invalid image format. Only PNG, JPG, JPEG, and WEBP are allowed.");
  }
  const mime = match[1];
  const rawBuffer = Buffer.from(match[2], "base64");
  if (rawBuffer.byteLength > 5 * 1024 * 1024) {
    throw new Error("Image exceeds the 5 MB file size limit.");
  }
  const ext = mime === "image/png" ? "png" : mime === "image/webp" ? "webp" : "jpg";
  const filename = `${crypto.randomUUID()}.${ext}`;
  const destination = path.resolve(uploadsDir, filename);
  if (!destination.startsWith(uploadsDir + path.sep)) {
    throw new Error("Invalid upload destination.");
  }
  fs.writeFileSync(destination, rawBuffer);
  return `/uploads/${filename}`;
}

app.post("/api/admin/upload", requireAdmin, (req: AuthenticatedRequest, res: Response) => {
  const { imageDataUrl } = req.body as { imageDataUrl?: unknown };
  if (typeof imageDataUrl !== "string") {
    res.status(400).json({ error: "Please select a valid image file to upload." });
    return;
  }
  try {
    const url = saveUploadedImage(imageDataUrl);
    res.status(201).json({ url });
  } catch (err: unknown) {
    res.status(400).json({ error: err instanceof Error ? err.message : "Upload failed." });
  }
});

// ---------------------------------------------------------------------------
// Customer Registration, Login & Profile Routes
// ---------------------------------------------------------------------------
app.post("/api/auth/register", (req: Request, res: Response) => {
  const { name, email, phone, password, confirmPassword } = req.body as Record<string, unknown>;

  if (typeof name !== "string" || name.trim().length < 2) {
    res.status(400).json({ error: "Full name must be at least 2 characters." });
    return;
  }
  if (typeof email !== "string" || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) {
    res.status(400).json({ error: "Please enter a valid email address." });
    return;
  }
  if (typeof phone !== "string" || !/^[0-9+\-\s()]{10,15}$/.test(phone.trim())) {
    res.status(400).json({ error: "Please enter a valid 10-digit phone number." });
    return;
  }
  if (typeof password !== "string" || password.length < 8) {
    res.status(400).json({ error: "Password must be at least 8 characters long." });
    return;
  }
  if (password !== confirmPassword) {
    res.status(400).json({ error: "Password and Confirm Password must match." });
    return;
  }

  const normalizedEmail = email.trim().toLowerCase();
  const duplicate = db.prepare("SELECT user_id FROM users WHERE email = ?").get(normalizedEmail);
  if (duplicate) {
    res.status(409).json({ error: "An account with this email is already registered." });
    return;
  }

  const passwordHash = hashPassword(password);
  const result = db
    .prepare("INSERT INTO users (name, email, phone, password, role, is_active) VALUES (?, ?, ?, ?, 'customer', 1)")
    .run(name.trim(), normalizedEmail, phone.trim(), passwordHash);

  const userId = Number(result.lastInsertRowid);
  db.prepare("INSERT OR IGNORE INTO cart (user_id) VALUES (?)").run(userId);

  const user = db
    .prepare("SELECT user_id, name, email, phone, role, is_active, created_at FROM users WHERE user_id = ?")
    .get(userId);
  const token = signToken(userId, "customer");
  res.status(201).json({ token, user });
});

app.post("/api/auth/login", (req: Request, res: Response) => {
  const { email, password } = req.body as Record<string, unknown>;
  if (typeof email !== "string" || typeof password !== "string") {
    res.status(400).json({ error: "Email and password are required." });
    return;
  }

  const normalizedEmail = email.trim().toLowerCase();
  const row = db
    .prepare("SELECT user_id, name, email, phone, password, role, is_active, created_at FROM users WHERE email = ?")
    .get(normalizedEmail) as
    | {
        user_id: number;
        name: string;
        email: string;
        phone: string;
        password: string;
        role: "customer" | "admin";
        is_active: number;
        created_at: string;
      }
    | undefined;

  if (!row || !verifyPassword(password, row.password)) {
    res.status(401).json({ error: "Invalid email or password." });
    return;
  }
  if (!row.is_active) {
    res.status(403).json({ error: "Your account has been deactivated. Contact support." });
    return;
  }

  const token = signToken(row.user_id, row.role);
  res.json({
    token,
    user: {
      user_id: row.user_id,
      name: row.name,
      email: row.email,
      phone: row.phone,
      role: row.role,
      is_active: row.is_active,
      created_at: row.created_at,
    },
  });
});

// Admin Setup / Login (First-run admin claim if no admin exists & ADMIN_PASSCODE unset)
app.get("/api/admin/bootstrap-status", (_req: Request, res: Response) => {
  const existingAdmin = db.prepare("SELECT user_id FROM users WHERE role = 'admin' LIMIT 1").get();
  const hasEnvPasscode = Boolean(process.env.ADMIN_PASSCODE && process.env.ADMIN_PASSCODE.trim().length > 0);
  res.json({
    needsSetup: !existingAdmin && !hasEnvPasscode,
    hasEnvPasscode,
  });
});

app.post("/api/admin/setup", (req: Request, res: Response) => {
  const existingAdmin = db.prepare("SELECT user_id FROM users WHERE role = 'admin' LIMIT 1").get();
  const envPasscode = process.env.ADMIN_PASSCODE?.trim();
  if (existingAdmin || envPasscode) {
    res.status(403).json({ error: "Administrator account is already configured." });
    return;
  }

  const { name, email, password } = req.body as Record<string, unknown>;
  if (typeof name !== "string" || name.trim().length < 2) {
    res.status(400).json({ error: "Admin name must be at least 2 characters." });
    return;
  }
  if (typeof email !== "string" || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) {
    res.status(400).json({ error: "Please enter a valid admin email." });
    return;
  }
  if (typeof password !== "string" || password.length < 8) {
    res.status(400).json({ error: "Admin password must be at least 8 characters." });
    return;
  }

  const normalizedEmail = email.trim().toLowerCase();
  const duplicate = db.prepare("SELECT user_id FROM users WHERE email = ?").get(normalizedEmail);
  if (duplicate) {
    res.status(409).json({ error: "This email is already used by a customer account." });
    return;
  }

  const hash = hashPassword(password);
  const result = db
    .prepare("INSERT INTO users (name, email, phone, password, role, is_active) VALUES (?, ?, '0000000000', ?, 'admin', 1)")
    .run(name.trim(), normalizedEmail, hash);

  const userId = Number(result.lastInsertRowid);
  const user = db
    .prepare("SELECT user_id, name, email, phone, role, is_active, created_at FROM users WHERE user_id = ?")
    .get(userId);
  const token = signToken(userId, "admin");
  res.status(201).json({ token, user });
});

app.post("/api/admin/login", (req: Request, res: Response) => {
  const { email, password } = req.body as Record<string, unknown>;
  if (typeof email !== "string" || typeof password !== "string") {
    res.status(400).json({ error: "Admin email and password are required." });
    return;
  }

  const normalizedEmail = email.trim().toLowerCase();
  const envPasscode = process.env.ADMIN_PASSCODE?.trim();

  // Optional environment passcode override
  if (envPasscode && password === envPasscode) {
    let admin = db
      .prepare("SELECT user_id, name, email, phone, role, is_active, created_at FROM users WHERE email = ? AND role = 'admin'")
      .get(normalizedEmail) as Record<string, unknown> | undefined;
    if (!admin) {
      const hash = hashPassword(envPasscode);
      const resInsert = db
        .prepare("INSERT INTO users (name, email, phone, password, role, is_active) VALUES ('CraveKart Admin', ?, '0000000000', ?, 'admin', 1)")
        .run(normalizedEmail, hash);
      admin = db
        .prepare("SELECT user_id, name, email, phone, role, is_active, created_at FROM users WHERE user_id = ?")
        .get(Number(resInsert.lastInsertRowid)) as Record<string, unknown>;
    }
    const token = signToken(Number(admin.user_id), "admin");
    res.json({ token, user: admin });
    return;
  }

  const row = db
    .prepare("SELECT user_id, name, email, phone, password, role, is_active, created_at FROM users WHERE email = ? AND role = 'admin'")
    .get(normalizedEmail) as
    | {
        user_id: number;
        name: string;
        email: string;
        phone: string;
        password: string;
        role: "admin";
        is_active: number;
        created_at: string;
      }
    | undefined;

  if (!row || !verifyPassword(password, row.password)) {
    res.status(401).json({ error: "Invalid administrator credentials." });
    return;
  }

  const token = signToken(row.user_id, "admin");
  res.json({
    token,
    user: {
      user_id: row.user_id,
      name: row.name,
      email: row.email,
      phone: row.phone,
      role: row.role,
      is_active: row.is_active,
      created_at: row.created_at,
    },
  });
});

app.get("/api/profile", requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const addresses = db
    .prepare("SELECT * FROM addresses WHERE user_id = ? ORDER BY address_id DESC")
    .all(req.user!.user_id);
  res.json({ user: req.user, addresses });
});

app.put("/api/profile", requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const { name, phone } = req.body as Record<string, unknown>;
  if (typeof name !== "string" || name.trim().length < 2) {
    res.status(400).json({ error: "Name must be at least 2 characters." });
    return;
  }
  if (typeof phone !== "string" || !/^[0-9+\-\s()]{10,15}$/.test(phone.trim())) {
    res.status(400).json({ error: "Please enter a valid 10-digit phone number." });
    return;
  }
  db.prepare("UPDATE users SET name = ?, phone = ? WHERE user_id = ?").run(
    name.trim(),
    phone.trim(),
    req.user!.user_id
  );
  const updated = db
    .prepare("SELECT user_id, name, email, phone, role, is_active, created_at FROM users WHERE user_id = ?")
    .get(req.user!.user_id);
  res.json({ user: updated });
});

app.put("/api/profile/password", requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const { currentPassword, newPassword, confirmPassword } = req.body as Record<string, unknown>;
  if (typeof currentPassword !== "string" || typeof newPassword !== "string") {
    res.status(400).json({ error: "Please provide both current and new password." });
    return;
  }
  if (newPassword.length < 8) {
    res.status(400).json({ error: "New password must be at least 8 characters." });
    return;
  }
  if (newPassword !== confirmPassword) {
    res.status(400).json({ error: "New password and confirmation do not match." });
    return;
  }

  const row = db.prepare("SELECT password FROM users WHERE user_id = ?").get(req.user!.user_id) as {
    password: string;
  };
  if (!verifyPassword(currentPassword, row.password)) {
    res.status(401).json({ error: "Current password is incorrect." });
    return;
  }

  db.prepare("UPDATE users SET password = ? WHERE user_id = ?").run(
    hashPassword(newPassword),
    req.user!.user_id
  );
  res.json({ message: "Password updated successfully." });
});

app.post("/api/addresses", requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const { full_name, phone, address, landmark = "", city, pincode } = req.body as Record<string, unknown>;
  if (typeof full_name !== "string" || full_name.trim().length < 2) {
    res.status(400).json({ error: "Recipient name is required." });
    return;
  }
  if (typeof phone !== "string" || !/^[0-9+\-\s()]{10,15}$/.test(phone.trim())) {
    res.status(400).json({ error: "Valid phone number is required." });
    return;
  }
  if (typeof address !== "string" || address.trim().length < 5) {
    res.status(400).json({ error: "Complete street address is required." });
    return;
  }
  if (typeof city !== "string" || city.trim().length < 2) {
    res.status(400).json({ error: "City is required." });
    return;
  }
  if (typeof pincode !== "string" || !/^[0-9]{5,6}$/.test(pincode.trim())) {
    res.status(400).json({ error: "Valid 6-digit PIN code is required." });
    return;
  }

  const result = db
    .prepare(
      "INSERT INTO addresses (user_id, full_name, phone, address, landmark, city, pincode) VALUES (?, ?, ?, ?, ?, ?, ?)"
    )
    .run(
      req.user!.user_id,
      full_name.trim(),
      phone.trim(),
      address.trim(),
      typeof landmark === "string" ? landmark.trim() : "",
      city.trim(),
      pincode.trim()
    );

  const created = db.prepare("SELECT * FROM addresses WHERE address_id = ?").get(Number(result.lastInsertRowid));
  const addresses = db.prepare("SELECT * FROM addresses WHERE user_id = ? ORDER BY address_id DESC").all(req.user!.user_id);
  res.status(201).json({ address: created, addresses });
});

app.delete("/api/addresses/:id", requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const addressId = Number(req.params.id);
  db.prepare("DELETE FROM addresses WHERE address_id = ? AND user_id = ?").run(addressId, req.user!.user_id);
  const addresses = db.prepare("SELECT * FROM addresses WHERE user_id = ? ORDER BY address_id DESC").all(req.user!.user_id);
  res.json({ addresses });
});

// ---------------------------------------------------------------------------
// Restaurants, Search, Categories, Mood Food & Smart Budget Mode
// ---------------------------------------------------------------------------
app.get("/api/restaurants", (req: Request, res: Response) => {
  const q = typeof req.query.q === "string" ? req.query.q.trim() : "";
  const category = typeof req.query.category === "string" ? req.query.category.trim() : "";
  const sort = typeof req.query.sort === "string" ? req.query.sort.trim() : "rating";

  let sql = "SELECT DISTINCT r.* FROM restaurants r";
  const params: string[] = [];

  if (category && category !== "All") {
    sql += " INNER JOIN menu_items m ON m.restaurant_id = r.restaurant_id";
  }

  const conditions = ["r.is_active = 1"];
  if (category && category !== "All") {
    conditions.push("m.category = ?");
    params.push(category);
  }
  if (q) {
    conditions.push(
      "(r.restaurant_name LIKE ? OR r.location LIKE ? OR r.description LIKE ? OR EXISTS (SELECT 1 FROM menu_items mi WHERE mi.restaurant_id = r.restaurant_id AND (mi.item_name LIKE ? OR mi.category LIKE ?)))"
    );
    const pattern = `%${q}%`;
    params.push(pattern, pattern, pattern, pattern, pattern);
  }

  sql += " WHERE " + conditions.join(" AND ");
  sql += sort === "name" ? " ORDER BY r.restaurant_name ASC" : " ORDER BY r.rating DESC, r.restaurant_id ASC";

  const restaurants = db.prepare(sql).all(...params);
  res.json({ restaurants });
});

app.get("/api/restaurants/:id", (req: Request, res: Response) => {
  const restaurantId = Number(req.params.id);
  if (!Number.isInteger(restaurantId) || restaurantId <= 0) {
    res.status(400).json({ error: "Invalid restaurant ID." });
    return;
  }

  const restaurant = db
    .prepare("SELECT * FROM restaurants WHERE restaurant_id = ? AND is_active = 1")
    .get(restaurantId);
  if (!restaurant) {
    res.status(404).json({ error: "Restaurant not found." });
    return;
  }

  const items = db
    .prepare(
      `
      SELECT m.*, r.restaurant_name, r.location, r.rating AS restaurant_rating
      FROM menu_items m
      INNER JOIN restaurants r ON r.restaurant_id = m.restaurant_id
      WHERE m.restaurant_id = ?
      ORDER BY m.is_available DESC, m.item_id ASC
      `
    )
    .all(restaurantId);

  res.json({ restaurant, items });
});

app.get("/api/menu", (req: Request, res: Response) => {
  const q = typeof req.query.q === "string" ? req.query.q.trim() : "";
  const category = typeof req.query.category === "string" ? req.query.category.trim() : "";
  const foodType = typeof req.query.foodType === "string" ? req.query.foodType.trim() : "";
  const mood = typeof req.query.mood === "string" ? req.query.mood.trim() : "";
  const maxPrice = req.query.maxPrice ? Number(req.query.maxPrice) : null;
  const sort = typeof req.query.sort === "string" ? req.query.sort.trim() : "rating";

  let sql = `
    SELECT m.*, r.restaurant_name, r.location, r.rating AS restaurant_rating
    FROM menu_items m
    INNER JOIN restaurants r ON r.restaurant_id = m.restaurant_id
    WHERE r.is_active = 1 AND m.is_available = 1
  `;
  const params: Array<string | number> = [];

  if (category && category !== "All") {
    sql += " AND (m.category = ? OR m.menu_group = ?)";
    params.push(category, category);
  }
  if (foodType === "Veg" || foodType === "Non-Veg") {
    sql += " AND m.food_type = ?";
    params.push(foodType);
  }
  if (mood && mood !== "All") {
    sql += " AND m.mood_tag = ?";
    params.push(mood);
  }
  if (maxPrice !== null && Number.isFinite(maxPrice) && maxPrice > 0) {
    sql += " AND m.price <= ?";
    params.push(maxPrice);
  }
  if (q) {
    sql += " AND (m.item_name LIKE ? OR m.description LIKE ? OR m.category LIKE ? OR r.restaurant_name LIKE ? OR r.location LIKE ?)";
    const pattern = `%${q}%`;
    params.push(pattern, pattern, pattern, pattern, pattern);
  }

  if (sort === "price_asc") {
    sql += " ORDER BY m.price ASC";
  } else if (sort === "price_desc") {
    sql += " ORDER BY m.price DESC";
  } else {
    sql += " ORDER BY r.rating DESC, m.item_id ASC";
  }

  const items = db.prepare(sql).all(...params);
  res.json({ items });
});

// Smart Budget Mode: returns items within budget + generated valid meal combos <= budget
app.get("/api/budget", (req: Request, res: Response) => {
  const budget = Number(req.query.budget);
  const foodType = typeof req.query.foodType === "string" ? req.query.foodType.trim() : "";

  if (!Number.isFinite(budget) || budget <= 0) {
    res.status(400).json({ error: "Please enter a valid positive budget in INR." });
    return;
  }

  let sql = `
    SELECT m.*, r.restaurant_name, r.location, r.rating AS restaurant_rating
    FROM menu_items m
    INNER JOIN restaurants r ON r.restaurant_id = m.restaurant_id
    WHERE r.is_active = 1 AND m.is_available = 1 AND m.price <= ?
  `;
  const params: Array<string | number> = [budget];

  if (foodType === "Veg" || foodType === "Non-Veg") {
    sql += " AND m.food_type = ?";
    params.push(foodType);
  }
  sql += " ORDER BY m.price ASC";

  const items = db.prepare(sql).all(...params) as Array<{
    item_id: number;
    restaurant_id: number;
    restaurant_name: string;
    item_name: string;
    category: string;
    price: number;
    image: string;
    food_type: string;
  }>;

  // Compute up to 4 real meal combinations (2 or 3 items from same restaurant when possible) <= budget
  const combos: Array<{
    title: string;
    items: typeof items;
    total: number;
    remaining: number;
  }> = [];

  for (let i = 0; i < items.length && combos.length < 4; i++) {
    for (let j = i + 1; j < items.length && combos.length < 4; j++) {
      const a = items[i];
      const b = items[j];
      if (a.restaurant_id === b.restaurant_id && a.price + b.price <= budget && a.category !== b.category) {
        const comboTotal = Number((a.price + b.price).toFixed(2));
        combos.push({
          title: `${a.restaurant_name} Value Duo`,
          items: [a, b],
          total: comboTotal,
          remaining: Number((budget - comboTotal).toFixed(2)),
        });
      }
    }
  }

  // Fallback cross-item duo if single-restaurant pairs didn't fill 2 combos
  if (combos.length === 0 && items.length >= 2) {
    const a = items[0];
    const b = items[1];
    if (a.price + b.price <= budget) {
      const comboTotal = Number((a.price + b.price).toFixed(2));
      combos.push({
        title: "Budget Saver Pair",
        items: [a, b],
        total: comboTotal,
        remaining: Number((budget - comboTotal).toFixed(2)),
      });
    }
  }

  res.json({ budget, items, combos });
});

// ---------------------------------------------------------------------------
// Database-Backed Shopping Cart (cart + cart_items tables)
// ---------------------------------------------------------------------------
function ensureUserCartId(userId: number): number {
  const existing = db.prepare("SELECT cart_id FROM cart WHERE user_id = ?").get(userId) as
    | { cart_id: number }
    | undefined;
  if (existing) return existing.cart_id;
  const created = db.prepare("INSERT INTO cart (user_id) VALUES (?)").run(userId);
  return Number(created.lastInsertRowid);
}

function getCartSnapshot(userId: number) {
  const cartId = ensureUserCartId(userId);
  const items = db
    .prepare(
      `
      SELECT
        ci.cart_item_id,
        ci.item_id,
        ci.quantity,
        m.item_name,
        m.price,
        m.category,
        m.image,
        m.food_type,
        m.is_available,
        m.restaurant_id,
        r.restaurant_name
      FROM cart_items ci
      INNER JOIN menu_items m ON m.item_id = ci.item_id
      INNER JOIN restaurants r ON r.restaurant_id = m.restaurant_id
      WHERE ci.cart_id = ?
      ORDER BY ci.cart_item_id DESC
      `
    )
    .all(cartId) as Array<{
    cart_item_id: number;
    item_id: number;
    quantity: number;
    item_name: string;
    price: number;
    category: string;
    image: string;
    food_type: string;
    is_available: number;
    restaurant_id: number;
    restaurant_name: string;
  }>;

  const subtotal = Number(items.reduce((sum, item) => sum + item.price * item.quantity, 0).toFixed(2));
  const deliveryFee = items.length === 0 ? 0 : subtotal >= 499 ? 0 : 35;
  const taxAmount = Number((subtotal * 0.05).toFixed(2));
  const totalAmount = Number((subtotal + deliveryFee + taxAmount).toFixed(2));

  return {
    cartId,
    items,
    summary: {
      subtotal,
      deliveryFee,
      taxAmount,
      totalAmount,
    },
  };
}

app.get("/api/cart", requireAuth, (req: AuthenticatedRequest, res: Response) => {
  res.json(getCartSnapshot(req.user!.user_id));
});

app.post("/api/cart/items", requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const { itemId, quantity = 1, replaceDifferentRestaurant = false } = req.body as Record<string, unknown>;
  const id = Number(itemId);
  const qty = Math.max(1, Math.min(20, Number(quantity) || 1));

  if (!Number.isInteger(id) || id <= 0) {
    res.status(400).json({ error: "Invalid food item." });
    return;
  }

  const menuItem = db
    .prepare(
      `
      SELECT m.item_id, m.restaurant_id, m.is_available, r.restaurant_name
      FROM menu_items m
      INNER JOIN restaurants r ON r.restaurant_id = m.restaurant_id
      WHERE m.item_id = ? AND r.is_active = 1
      `
    )
    .get(id) as
    | { item_id: number; restaurant_id: number; is_available: number; restaurant_name: string }
    | undefined;

  if (!menuItem || !menuItem.is_available) {
    res.status(404).json({ error: "This dish is currently unavailable." });
    return;
  }

  const cartId = ensureUserCartId(req.user!.user_id);

  // Prevent mixing food items from unrelated restaurants unless customer confirms replace
  const currentRestaurants = db
    .prepare(
      `
      SELECT DISTINCT m.restaurant_id, r.restaurant_name
      FROM cart_items ci
      INNER JOIN menu_items m ON m.item_id = ci.item_id
      INNER JOIN restaurants r ON r.restaurant_id = m.restaurant_id
      WHERE ci.cart_id = ?
      `
    )
    .all(cartId) as Array<{ restaurant_id: number; restaurant_name: string }>;

  if (
    currentRestaurants.length > 0 &&
    currentRestaurants.some((r) => r.restaurant_id !== menuItem.restaurant_id)
  ) {
    if (!replaceDifferentRestaurant) {
      res.status(409).json({
        code: "DIFFERENT_RESTAURANT",
        currentRestaurant: currentRestaurants[0].restaurant_name,
        newRestaurant: menuItem.restaurant_name,
        error: `Your cart has items from ${currentRestaurants[0].restaurant_name}. Replace cart to order from ${menuItem.restaurant_name}?`,
      });
      return;
    }
    db.prepare("DELETE FROM cart_items WHERE cart_id = ?").run(cartId);
  }

  const existingItem = db
    .prepare("SELECT cart_item_id, quantity FROM cart_items WHERE cart_id = ? AND item_id = ?")
    .get(cartId, id) as { cart_item_id: number; quantity: number } | undefined;

  if (existingItem) {
    db.prepare("UPDATE cart_items SET quantity = ? WHERE cart_item_id = ?").run(
      Math.min(20, existingItem.quantity + qty),
      existingItem.cart_item_id
    );
  } else {
    db.prepare("INSERT INTO cart_items (cart_id, item_id, quantity) VALUES (?, ?, ?)").run(cartId, id, qty);
  }

  res.status(201).json(getCartSnapshot(req.user!.user_id));
});

app.patch("/api/cart/items/:cartItemId", requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const cartItemId = Number(req.params.cartItemId);
  const qty = Number((req.body as Record<string, unknown>).quantity);
  if (!Number.isInteger(cartItemId) || cartItemId <= 0 || !Number.isFinite(qty)) {
    res.status(400).json({ error: "Invalid quantity update." });
    return;
  }

  const cartId = ensureUserCartId(req.user!.user_id);
  const existing = db
    .prepare("SELECT cart_item_id FROM cart_items WHERE cart_item_id = ? AND cart_id = ?")
    .get(cartItemId, cartId);

  if (!existing) {
    res.status(404).json({ error: "Cart item not found." });
    return;
  }

  if (qty <= 0) {
    db.prepare("DELETE FROM cart_items WHERE cart_item_id = ? AND cart_id = ?").run(cartItemId, cartId);
  } else {
    db.prepare("UPDATE cart_items SET quantity = ? WHERE cart_item_id = ? AND cart_id = ?").run(
      Math.min(20, Math.round(qty)),
      cartItemId,
      cartId
    );
  }

  res.json(getCartSnapshot(req.user!.user_id));
});

app.delete("/api/cart/items/:cartItemId", requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const cartItemId = Number(req.params.cartItemId);
  const cartId = ensureUserCartId(req.user!.user_id);
  db.prepare("DELETE FROM cart_items WHERE cart_item_id = ? AND cart_id = ?").run(cartItemId, cartId);
  res.json(getCartSnapshot(req.user!.user_id));
});

app.delete("/api/cart", requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const cartId = ensureUserCartId(req.user!.user_id);
  db.prepare("DELETE FROM cart_items WHERE cart_id = ?").run(cartId);
  res.json(getCartSnapshot(req.user!.user_id));
});

// ---------------------------------------------------------------------------
// Orders & Checkout Routes (orders + order_items + addresses)
// ---------------------------------------------------------------------------
function getOrdersForUser(userId: number) {
  const orders = db
    .prepare(
      `
      SELECT o.*, r.restaurant_name
      FROM orders o
      LEFT JOIN restaurants r ON r.restaurant_id = o.restaurant_id
      WHERE o.user_id = ?
      ORDER BY o.order_id DESC
      `
    )
    .all(userId) as Array<Record<string, unknown>>;

  const itemsStmt = db.prepare("SELECT * FROM order_items WHERE order_id = ? ORDER BY order_item_id ASC");
  return orders.map((order) => ({
    ...order,
    items: itemsStmt.all(order.order_id as number),
  }));
}

app.get("/api/orders", requireAuth, (req: AuthenticatedRequest, res: Response) => {
  res.json({ orders: getOrdersForUser(req.user!.user_id) });
});

app.post("/api/orders", requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const {
    fullName,
    phone,
    address,
    landmark = "",
    city,
    pincode,
    paymentMethod,
    saveAddress = true,
  } = req.body as Record<string, unknown>;

  if (typeof fullName !== "string" || fullName.trim().length < 2) {
    res.status(400).json({ error: "Please enter recipient full name." });
    return;
  }
  if (typeof phone !== "string" || !/^[0-9+\-\s()]{10,15}$/.test(phone.trim())) {
    res.status(400).json({ error: "Please enter a valid phone number." });
    return;
  }
  if (typeof address !== "string" || address.trim().length < 5) {
    res.status(400).json({ error: "Please enter your complete street address." });
    return;
  }
  if (typeof city !== "string" || city.trim().length < 2) {
    res.status(400).json({ error: "Please enter your city." });
    return;
  }
  if (typeof pincode !== "string" || !/^[0-9]{5,6}$/.test(pincode.trim())) {
    res.status(400).json({ error: "Please enter a valid 6-digit PIN code." });
    return;
  }
  if (paymentMethod !== "Cash on Delivery" && paymentMethod !== "Demo Online Payment") {
    res.status(400).json({ error: "Select Cash on Delivery or Demo Online Payment." });
    return;
  }

  const snapshot = getCartSnapshot(req.user!.user_id);
  if (snapshot.items.length === 0) {
    res.status(400).json({ error: "Your cart is empty." });
    return;
  }
  if (snapshot.items.some((i) => !i.is_available)) {
    res.status(400).json({ error: "Some items in your cart are no longer available. Please review your cart." });
    return;
  }

  const formattedAddress = `${fullName.trim()} (${phone.trim()}), ${address.trim()}${
    typeof landmark === "string" && landmark.trim() ? `, Near ${landmark.trim()}` : ""
  }, ${city.trim()} - ${pincode.trim()}`;

  const orderCode = `CK-${crypto.randomInt(100000, 999999)}`;
  const paymentStatus = paymentMethod === "Demo Online Payment" ? "Demo Paid" : "Pay on Delivery";
  const initialOrderStatus = paymentMethod === "Demo Online Payment" ? "Confirmed" : "Pending";

  const newOrderId = db.transaction(() => {
    const resOrder = db
      .prepare(
        `
        INSERT INTO orders (
          order_code, user_id, restaurant_id, subtotal_amount, delivery_fee, tax_amount,
          total_amount, payment_method, payment_status, order_status, delivery_address
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `
      )
      .run(
        orderCode,
        req.user!.user_id,
        snapshot.items[0].restaurant_id,
        snapshot.summary.subtotal,
        snapshot.summary.deliveryFee,
        snapshot.summary.taxAmount,
        snapshot.summary.totalAmount,
        paymentMethod,
        paymentStatus,
        initialOrderStatus,
        formattedAddress
      );

    const orderId = Number(resOrder.lastInsertRowid);
    const insertOrderItem = db.prepare(
      "INSERT INTO order_items (order_id, item_id, item_name, quantity, price) VALUES (?, ?, ?, ?, ?)"
    );

    for (const item of snapshot.items) {
      insertOrderItem.run(orderId, item.item_id, item.item_name, item.quantity, item.price);
    }

    if (saveAddress) {
      db.prepare(
        "INSERT INTO addresses (user_id, full_name, phone, address, landmark, city, pincode) VALUES (?, ?, ?, ?, ?, ?, ?)"
      ).run(
        req.user!.user_id,
        fullName.trim(),
        phone.trim(),
        address.trim(),
        typeof landmark === "string" ? landmark.trim() : "",
        city.trim(),
        pincode.trim()
      );
    }

    db.prepare("DELETE FROM cart_items WHERE cart_id = ?").run(snapshot.cartId);
    return orderId;
  })();

  const createdOrder = db
    .prepare(
      `
      SELECT o.*, r.restaurant_name
      FROM orders o
      LEFT JOIN restaurants r ON r.restaurant_id = o.restaurant_id
      WHERE o.order_id = ?
      `
    )
    .get(newOrderId) as Record<string, unknown>;
  const orderItems = db.prepare("SELECT * FROM order_items WHERE order_id = ?").all(newOrderId);

  res.status(201).json({ order: { ...createdOrder, items: orderItems } });
});

app.post("/api/orders/:id/cancel", requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const orderId = Number(req.params.id);
  const order = db
    .prepare("SELECT * FROM orders WHERE order_id = ? AND user_id = ?")
    .get(orderId, req.user!.user_id) as { order_id: number; order_status: string } | undefined;

  if (!order) {
    res.status(404).json({ error: "Order not found." });
    return;
  }

  if (order.order_status !== "Pending" && order.order_status !== "Confirmed") {
    res.status(400).json({
      error: `Orders in "${order.order_status}" stage can no longer be cancelled.`,
    });
    return;
  }

  db.prepare("UPDATE orders SET order_status = 'Cancelled' WHERE order_id = ? AND user_id = ?").run(
    orderId,
    req.user!.user_id
  );
  res.json({ orders: getOrdersForUser(req.user!.user_id) });
});

// ---------------------------------------------------------------------------
// Admin Dashboard & Management APIs (Strict RBAC: requireAdmin)
// ---------------------------------------------------------------------------
app.get("/api/admin/overview", requireAdmin, (_req: AuthenticatedRequest, res: Response) => {
  const stats = {
    totalRestaurants: (db.prepare("SELECT COUNT(*) AS c FROM restaurants").get() as { c: number }).c,
    totalFoodItems: (db.prepare("SELECT COUNT(*) AS c FROM menu_items").get() as { c: number }).c,
    totalCustomers: (db.prepare("SELECT COUNT(*) AS c FROM users WHERE role = 'customer'").get() as { c: number }).c,
    totalOrders: (db.prepare("SELECT COUNT(*) AS c FROM orders").get() as { c: number }).c,
    totalRevenue: Number(
      (
        db
          .prepare("SELECT COALESCE(SUM(total_amount), 0) AS total FROM orders WHERE order_status != 'Cancelled'")
          .get() as { total: number }
      ).total.toFixed(2)
    ),
  };

  const restaurants = db.prepare("SELECT * FROM restaurants ORDER BY restaurant_id DESC").all();
  const menuItems = db
    .prepare(
      `
      SELECT m.*, r.restaurant_name
      FROM menu_items m
      INNER JOIN restaurants r ON r.restaurant_id = m.restaurant_id
      ORDER BY m.item_id DESC
      `
    )
    .all();

  const ordersRaw = db
    .prepare(
      `
      SELECT o.*, u.name AS customer_name, u.email AS customer_email, u.phone AS customer_phone, r.restaurant_name
      FROM orders o
      INNER JOIN users u ON u.user_id = o.user_id
      LEFT JOIN restaurants r ON r.restaurant_id = o.restaurant_id
      ORDER BY o.order_id DESC
      `
    )
    .all() as Array<Record<string, unknown>>;

  const orderItemsStmt = db.prepare("SELECT * FROM order_items WHERE order_id = ?");
  const orders = ordersRaw.map((o) => ({
    ...o,
    items: orderItemsStmt.all(o.order_id as number),
  }));

  const customers = db
    .prepare(
      `
      SELECT
        u.user_id, u.name, u.email, u.phone, u.is_active, u.created_at,
        COUNT(o.order_id) AS order_count,
        COALESCE(SUM(CASE WHEN o.order_status != 'Cancelled' THEN o.total_amount ELSE 0 END), 0) AS total_spent
      FROM users u
      LEFT JOIN orders o ON o.user_id = u.user_id
      WHERE u.role = 'customer'
      GROUP BY u.user_id
      ORDER BY u.user_id DESC
      `
    )
    .all();

  res.json({ stats, restaurants, menuItems, orders, customers });
});

app.post("/api/admin/restaurants", requireAdmin, (req: AuthenticatedRequest, res: Response) => {
  const {
    restaurant_name,
    location,
    description,
    restaurant_image,
    food_image,
    rating = 4.5,
  } = req.body as Record<string, unknown>;

  if (typeof restaurant_name !== "string" || restaurant_name.trim().length < 2) {
    res.status(400).json({ error: "Restaurant name is required." });
    return;
  }
  if (typeof location !== "string" || location.trim().length < 2) {
    res.status(400).json({ error: "Location is required." });
    return;
  }
  if (typeof description !== "string" || description.trim().length < 5) {
    res.status(400).json({ error: "Description is required." });
    return;
  }

  let restImg = "/src/assets/images/rest_interior_saffron_1796137488060.jpg";
  let foodImg = "/src/assets/images/dish_hyderabadi_biryani_1796137489120.jpg";

  try {
    if (typeof restaurant_image === "string" && restaurant_image.startsWith("data:image/")) {
      restImg = saveUploadedImage(restaurant_image);
    } else if (typeof restaurant_image === "string" && restaurant_image.trim()) {
      restImg = restaurant_image.trim();
    }

    if (typeof food_image === "string" && food_image.startsWith("data:image/")) {
      foodImg = saveUploadedImage(food_image);
    } else if (typeof food_image === "string" && food_image.trim()) {
      foodImg = food_image.trim();
    }
  } catch (err: unknown) {
    res.status(400).json({ error: err instanceof Error ? err.message : "Invalid image." });
    return;
  }

  const cleanRating = Math.max(1, Math.min(5, Number(rating) || 4.5));
  const result = db
    .prepare(
      "INSERT INTO restaurants (restaurant_name, location, description, restaurant_image, food_image, rating, is_active, is_demo) VALUES (?, ?, ?, ?, ?, ?, 1, 0)"
    )
    .run(restaurant_name.trim(), location.trim(), description.trim(), restImg, foodImg, cleanRating);

  const restaurant = db
    .prepare("SELECT * FROM restaurants WHERE restaurant_id = ?")
    .get(Number(result.lastInsertRowid));
  res.status(201).json({ restaurant });
});

app.put("/api/admin/restaurants/:id", requireAdmin, (req: AuthenticatedRequest, res: Response) => {
  const id = Number(req.params.id);
  const existing = db.prepare("SELECT * FROM restaurants WHERE restaurant_id = ?").get(id) as
    | Record<string, unknown>
    | undefined;
  if (!existing) {
    res.status(404).json({ error: "Restaurant not found." });
    return;
  }

  const { restaurant_name, location, description, restaurant_image, food_image, rating, is_active } =
    req.body as Record<string, unknown>;

  let restImg = existing.restaurant_image as string;
  let foodImg = existing.food_image as string;

  try {
    if (typeof restaurant_image === "string" && restaurant_image.startsWith("data:image/")) {
      restImg = saveUploadedImage(restaurant_image);
    } else if (typeof restaurant_image === "string" && restaurant_image.trim()) {
      restImg = restaurant_image.trim();
    }

    if (typeof food_image === "string" && food_image.startsWith("data:image/")) {
      foodImg = saveUploadedImage(food_image);
    } else if (typeof food_image === "string" && food_image.trim()) {
      foodImg = food_image.trim();
    }
  } catch (err: unknown) {
    res.status(400).json({ error: err instanceof Error ? err.message : "Invalid image." });
    return;
  }

  db.prepare(
    `
    UPDATE restaurants
    SET restaurant_name = ?, location = ?, description = ?, restaurant_image = ?, food_image = ?, rating = ?, is_active = ?
    WHERE restaurant_id = ?
    `
  ).run(
    typeof restaurant_name === "string" && restaurant_name.trim() ? restaurant_name.trim() : existing.restaurant_name,
    typeof location === "string" && location.trim() ? location.trim() : existing.location,
    typeof description === "string" && description.trim() ? description.trim() : existing.description,
    restImg,
    foodImg,
    rating !== undefined ? Math.max(1, Math.min(5, Number(rating) || 4.5)) : existing.rating,
    is_active !== undefined ? (is_active ? 1 : 0) : existing.is_active,
    id
  );

  const updated = db.prepare("SELECT * FROM restaurants WHERE restaurant_id = ?").get(id);
  res.json({ restaurant: updated });
});

app.delete("/api/admin/restaurants/:id", requireAdmin, (req: AuthenticatedRequest, res: Response) => {
  const id = Number(req.params.id);
  db.prepare("DELETE FROM restaurants WHERE restaurant_id = ?").run(id);
  res.json({ deleted: true });
});

app.post("/api/admin/menu-items", requireAdmin, (req: AuthenticatedRequest, res: Response) => {
  const {
    restaurant_id,
    item_name,
    category,
    menu_group = "Main Course",
    mood_tag = "Happy",
    description,
    price,
    image,
    food_type = "Veg",
    is_available = true,
  } = req.body as Record<string, unknown>;

  const restId = Number(restaurant_id);
  const numPrice = Number(price);
  if (!Number.isInteger(restId) || restId <= 0) {
    res.status(400).json({ error: "Please select a valid restaurant." });
    return;
  }
  if (typeof item_name !== "string" || item_name.trim().length < 2) {
    res.status(400).json({ error: "Food item name is required." });
    return;
  }
  if (!Number.isFinite(numPrice) || numPrice <= 0) {
    res.status(400).json({ error: "Price must be greater than 0." });
    return;
  }

  let imgUrl = "/src/assets/images/dish_paneer_butter_1796137490482.jpg";
  try {
    if (typeof image === "string" && image.startsWith("data:image/")) {
      imgUrl = saveUploadedImage(image);
    } else if (typeof image === "string" && image.trim()) {
      imgUrl = image.trim();
    }
  } catch (err: unknown) {
    res.status(400).json({ error: err instanceof Error ? err.message : "Invalid image." });
    return;
  }

  const result = db
    .prepare(
      `
      INSERT INTO menu_items (
        restaurant_id, item_name, category, menu_group, mood_tag, description, price, image, food_type, is_available
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `
    )
    .run(
      restId,
      item_name.trim(),
      typeof category === "string" && category.trim() ? category.trim() : "North Indian",
      typeof menu_group === "string" && menu_group.trim() ? menu_group.trim() : "Main Course",
      typeof mood_tag === "string" && mood_tag.trim() ? mood_tag.trim() : "Happy",
      typeof description === "string" ? description.trim() : "",
      numPrice,
      imgUrl,
      food_type === "Non-Veg" ? "Non-Veg" : "Veg",
      is_available ? 1 : 0
    );

  const item = db
    .prepare("SELECT m.*, r.restaurant_name FROM menu_items m INNER JOIN restaurants r ON r.restaurant_id = m.restaurant_id WHERE m.item_id = ?")
    .get(Number(result.lastInsertRowid));
  res.status(201).json({ item });
});

app.put("/api/admin/menu-items/:id", requireAdmin, (req: AuthenticatedRequest, res: Response) => {
  const id = Number(req.params.id);
  const existing = db.prepare("SELECT * FROM menu_items WHERE item_id = ?").get(id) as
    | Record<string, unknown>
    | undefined;
  if (!existing) {
    res.status(404).json({ error: "Menu item not found." });
    return;
  }

  const {
    restaurant_id,
    item_name,
    category,
    menu_group,
    mood_tag,
    description,
    price,
    image,
    food_type,
    is_available,
  } = req.body as Record<string, unknown>;

  let imgUrl = existing.image as string;
  try {
    if (typeof image === "string" && image.startsWith("data:image/")) {
      imgUrl = saveUploadedImage(image);
    } else if (typeof image === "string" && image.trim()) {
      imgUrl = image.trim();
    }
  } catch (err: unknown) {
    res.status(400).json({ error: err instanceof Error ? err.message : "Invalid image." });
    return;
  }

  db.prepare(
    `
    UPDATE menu_items
    SET restaurant_id = ?, item_name = ?, category = ?, menu_group = ?, mood_tag = ?, description = ?, price = ?, image = ?, food_type = ?, is_available = ?
    WHERE item_id = ?
    `
  ).run(
    restaurant_id ? Number(restaurant_id) : existing.restaurant_id,
    typeof item_name === "string" && item_name.trim() ? item_name.trim() : existing.item_name,
    typeof category === "string" && category.trim() ? category.trim() : existing.category,
    typeof menu_group === "string" && menu_group.trim() ? menu_group.trim() : existing.menu_group,
    typeof mood_tag === "string" && mood_tag.trim() ? mood_tag.trim() : existing.mood_tag,
    typeof description === "string" ? description.trim() : existing.description,
    price !== undefined && Number(price) > 0 ? Number(price) : existing.price,
    imgUrl,
    food_type === "Veg" || food_type === "Non-Veg" ? food_type : existing.food_type,
    is_available !== undefined ? (is_available ? 1 : 0) : existing.is_available,
    id
  );

  const updated = db
    .prepare("SELECT m.*, r.restaurant_name FROM menu_items m INNER JOIN restaurants r ON r.restaurant_id = m.restaurant_id WHERE m.item_id = ?")
    .get(id);
  res.json({ item: updated });
});

app.delete("/api/admin/menu-items/:id", requireAdmin, (req: AuthenticatedRequest, res: Response) => {
  const id = Number(req.params.id);
  db.prepare("DELETE FROM menu_items WHERE item_id = ?").run(id);
  res.json({ deleted: true });
});

app.patch("/api/admin/orders/:id/status", requireAdmin, (req: AuthenticatedRequest, res: Response) => {
  const id = Number(req.params.id);
  const { order_status } = req.body as { order_status?: unknown };
  const allowed = ["Pending", "Confirmed", "Preparing", "Out for Delivery", "Delivered", "Cancelled"];
  if (typeof order_status !== "string" || !allowed.includes(order_status)) {
    res.status(400).json({ error: "Invalid order status." });
    return;
  }
  db.prepare("UPDATE orders SET order_status = ? WHERE order_id = ?").run(order_status, id);
  res.json({ updated: true, order_status });
});

app.patch("/api/admin/customers/:id/status", requireAdmin, (req: AuthenticatedRequest, res: Response) => {
  const id = Number(req.params.id);
  const { is_active } = req.body as { is_active?: unknown };
  db.prepare("UPDATE users SET is_active = ? WHERE user_id = ? AND role = 'customer'").run(
    is_active ? 1 : 0,
    id
  );
  res.json({ updated: true });
});

// ---------------------------------------------------------------------------
// Start Express + Vite Server on Port 3000
// ---------------------------------------------------------------------------
async function startServer(): Promise<void> {
  const port = Number(process.env.PORT) || 3000;
  const httpServer = http.createServer(app);
  let viteInstance: { close: () => Promise<void>; middlewares: express.RequestHandler } | null = null;

  if (process.env.NODE_ENV !== "production") {
    const vitePromise = (async () => {
      const { createServer: createViteServer } = await import("vite");
      const vite = await createViteServer({
        server: {
          middlewareMode: true,
          hmr: process.env.DISABLE_HMR === "true" ? false : { server: httpServer },
        },
        appType: "spa",
      });
      viteInstance = vite;
      return vite;
    })();

    vitePromise.catch((err) => {
      console.error("Failed to initialize Vite dev middleware:", err);
      process.exit(1);
    });

    app.use((req, res, next) => {
      vitePromise
        .then((vite) => vite.middlewares(req, res, next))
        .catch(next);
    });
  } else {
    const distDir = path.resolve(process.cwd(), "dist");
    app.use(express.static(distDir));
    app.get("*", (_req, res) => {
      const indexFile = path.join(distDir, "index.html");
      if (fs.existsSync(indexFile)) {
        res.sendFile(indexFile);
      } else {
        res.status(404).send("Application build not found.");
      }
    });
  }

  await new Promise<void>((resolve) => {
    httpServer.listen(port, "0.0.0.0", () => {
      console.log(`CraveKart server listening on http://0.0.0.0:${port}`);
      resolve();
    });
  });

  const shutdown = () => {
    void (async () => {
      try {
        if (viteInstance) {
          await viteInstance.close();
        }
      } finally {
        httpServer.close(() => process.exit(0));
      }
    })();
  };

  process.once("SIGINT", shutdown);
  process.once("SIGTERM", shutdown);
}

startServer().catch((err) => {
  console.error("Failed to start server:", err);
  process.exit(1);
});

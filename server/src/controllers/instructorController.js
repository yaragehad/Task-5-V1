import Joi from 'joi';
import { Instructor } from '../models/Instructor.js';

// =============================================================================
//  INSTRUCTOR PORTAL CONTROLLER  —  [SECURITY FIX] hardened against NoSQL injection
// =============================================================================
//
// Defense in depth — every request passes through these layers:
//   1. express-mongo-sanitize (app.js): strips keys starting with `$` / containing
//      `.` from body, query and params  -> block-list of Mongo operators.
//   2. Joi (here): per-route allow-list — only the expected fields, and they MUST
//      be strings of a sane length. Objects/arrays/numbers are rejected.
//   3. Server-built queries: the client never supplies a Mongo filter; we build
//      it ourselves from validated strings (and escape any regex input).
//   4. bcrypt: the password is never compared inside the DB query, and the stored
//      value is a hash, so there is nothing to brute-force with $regex.
//   5. Field privacy: secret fields are `select: false` in the model and every
//      response is built from an explicit list of public fields.
// =============================================================================

// Public fields that may leave the server for the directory and search.
const PUBLIC_FIELDS = 'name department role';

// [SECURITY FIX] Only non-secret fields are returned after login.
// apiKey / privateEmail / privatePhone / password are never sent to the client.
function publicProfile(doc) {
  return {
    id: doc._id.toString(),
    name: doc.name,
    username: doc.username,
    department: doc.department,
    role: doc.role
  };
}

// [SECURITY FIX] Escape regex metacharacters so user input is matched literally.
// Without this, a search like "a.*" or "(a+)+$" would be interpreted as a
// pattern (regex injection / ReDoS) instead of plain text.
function escapeRegex(text) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

// [SECURITY FIX] Login must receive exactly two strings.
// {"$ne": null}, {"$regex": "^S"}, {} (left over after sanitizing), numbers or
// arrays all fail `Joi.string()` -> 400 before the database is touched.
const loginSchema = Joi.object({
  username: Joi.string().trim().min(1).max(50).required(),
  password: Joi.string().min(1).max(128).required()
});

// POST /api/instructors/login
export async function loginInstructor(req, res, next) {
  try {
    const { value, error } = loginSchema.validate(req.body);
    if (error) {
      // Same message for every malformed body, so a right vs wrong $regex guess
      // produces an identical response (no true/false oracle).
      return res.status(400).json({ message: 'username and password must be strings' });
    }

    // [SECURITY FIX] Query by username ONLY (a validated string), and explicitly
    // opt in to the hidden password hash for this one comparison.
    // The password is never part of the DB filter anymore.
    const instructor = await Instructor.findOne({ username: value.username }).select('+password');

    // [SECURITY FIX] Verify with bcrypt. Unknown user and wrong password get the
    // SAME 401 so attackers cannot enumerate valid usernames.
    const ok = instructor && (await instructor.comparePassword(value.password));
    if (!ok) {
      return res.status(401).json({ message: 'Invalid credentials' });
    }
    return res.json({ instructor: publicProfile(instructor) });
  } catch (err) {
    next(err);
  }
}

// GET /api/instructors
// Public directory — only public fields.
export async function getDirectory(req, res, next) {
  try {
    const instructors = await Instructor.find()
      .select(PUBLIC_FIELDS)
      .sort({ name: 1 })
      .lean();
    res.json({ instructors });
  } catch (err) {
    next(err);
  }
}

// [SECURITY FIX] Allow-list of searchable fields. Anything else the client sends
// (role, username, password, $where, ...) is silently DROPPED by stripUnknown,
// so the attacker cannot choose what to filter on.
const searchSchema = Joi.object({
  name: Joi.string().trim().max(100).allow(''),
  department: Joi.string().trim().max(100).allow('')
});

// GET /api/instructors/search?name=...&department=...
export async function searchInstructors(req, res, next) {
  try {
    const { value, error } = searchSchema.validate(req.query, { stripUnknown: true });
    if (error) {
      // e.g. ?name[x]=1 or ?name=a&name=b (not a single string)
      return res.status(400).json({ message: 'Invalid search parameters' });
    }

    // [SECURITY FIX] The SERVER builds the filter from validated strings — the
    // raw req.query is never handed to MongoDB.
    const filter = {};
    if (value.name) {
      // Case-insensitive "contains" search; input is escaped so it is literal.
      filter.name = { $regex: escapeRegex(value.name), $options: 'i' };
    }
    if (value.department) {
      filter.department = value.department; // exact match on a plain string
    }

    // [SECURITY FIX] Explicit projection: only public fields are ever returned.
    const instructors = await Instructor.find(filter)
      .select(PUBLIC_FIELDS)
      .sort({ name: 1 })
      .limit(50)
      .lean();
    res.json({ count: instructors.length, instructors });
  } catch (err) {
    next(err);
  }
}

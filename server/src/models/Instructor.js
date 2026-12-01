import mongoose from 'mongoose';
import bcrypt from 'bcryptjs';

// Instructor Portal account.
//
// [SECURITY FIX] Two changes compared to the vulnerable lab version:
//   1. Passwords are hashed with bcrypt (pre-save hook) — never stored in
//      plaintext, so a $regex "oracle" has nothing readable to match against.
//   2. Secret fields use `select: false`, so they are NOT returned by any query
//      unless the code explicitly asks for them (e.g. `.select('+password')`).
//      Secure by default: forgetting a projection can no longer leak secrets.
const instructorSchema = new mongoose.Schema(
  {
    // Public fields (shown in the directory / search).
    name: { type: String, required: true, trim: true, maxlength: 100 },
    username: { type: String, required: true, unique: true, trim: true, maxlength: 50 },
    department: { type: String, trim: true, maxlength: 100 },
    role: { type: String, enum: ['instructor', 'superadmin'], default: 'instructor' },

    // [SECURITY FIX] Private fields — hidden from every query by default.
    password: { type: String, required: true, select: false }, // bcrypt hash
    apiKey: { type: String, select: false },
    privateEmail: { type: String, select: false },
    privatePhone: { type: String, select: false }
  },
  { timestamps: true }
);

// [SECURITY FIX] Hash the password whenever it is created or changed.
// Runs on .save() and Model.create() (NOT on insertMany — see the seed script).
instructorSchema.pre('save', async function () {
  if (!this.isModified('password')) return;
  this.password = await bcrypt.hash(this.password, 10);
});

// [SECURITY FIX] Compare a plaintext candidate against the stored hash.
// bcrypt.compare only works on strings, so it cannot be tricked by operators.
instructorSchema.methods.comparePassword = function (candidate) {
  return bcrypt.compare(candidate, this.password);
};

export const Instructor = mongoose.model('Instructor', instructorSchema);

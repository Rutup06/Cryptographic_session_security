import { hashPassword, verifyPassword } from '../crypto/passwords.js';

// Precomputed dummy hash used when a username is not found so login
// takes constant computational work (mitigates timing-based user enumeration).
const DUMMY_PASSWORD_HASH = hashPassword('dummy-constant-time-padding-secret');

export class InMemoryUserStore {
  constructor(seedUsers = defaultSeedUsers()) {
    this.usersById = new Map();
    this.usersByUsername = new Map();

    for (const u of seedUsers) {
      const record = {
        id: String(u.id),
        username: u.username.toLowerCase(),
        displayName: u.displayName,
        email: u.email,
        role: u.role,
        department: u.department,
        passwordHash: hashPassword(u.password),
      };
      this.usersById.set(record.id, record);
      this.usersByUsername.set(record.username, record);
    }
  }

  authenticate(username, password) {
    if (typeof username !== 'string' || typeof password !== 'string') {
      return null;
    }

    const normalized = username.trim().toLowerCase();
    const user = this.usersByUsername.get(normalized);

    if (!user) {
      verifyPassword(password, DUMMY_PASSWORD_HASH);
      return null;
    }

    const valid = verifyPassword(password, user.passwordHash);
    if (!valid) {
      return null;
    }

    return toPublicUser(user);
  }

  findPublicById(id) {
    const user = this.usersById.get(String(id));
    return user ? toPublicUser(user) : null;
  }
}

export function toPublicUser(user) {
  return {
    id: user.id,
    username: user.username,
    displayName: user.displayName,
    email: user.email,
    role: user.role,
    department: user.department,
  };
}

function defaultSeedUsers() {
  return [
    {
      id: '1001',
      username: 'alice',
      displayName: 'Alice Vance',
      email: 'alice@example.internal',
      role: 'user',
      department: 'Engineering',
      password: 'AliceStrongPassword!2026',
    },
    {
      id: '1002',
      username: 'bob',
      displayName: 'Bob Mercer',
      email: 'bob@example.internal',
      role: 'admin',
      department: 'Security Operations',
      password: 'BobAdminPassword!2026',
    },
  ];
}

export interface AuthenticatedUser {
  id: string;
  roles: string[];
}

export interface GraphQLContext {
  user: AuthenticatedUser | null;
}

export function requireRole(context: GraphQLContext, requiredRole: string): AuthenticatedUser {
  if (!context.user) {
    throw new Error("Unauthorized");
  }
  if (!context.user.roles.includes(requiredRole)) {
    throw new Error("Forbidden");
  }
  return context.user;
}

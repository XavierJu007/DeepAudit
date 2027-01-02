import { readFileSync } from "node:fs";
import { join } from "node:path";
import { ApolloServer } from "@apollo/server";
import depthLimit from "graphql-depth-limit";
import type { GraphQLContext } from "./auth";
import { resolvers } from "./resolvers";

const typeDefs = readFileSync(join(__dirname, "schema.graphql"), "utf-8");

export function createSafeGraphQLServer(): ApolloServer<GraphQLContext> {
  const isDev = process.env.NODE_ENV !== "production";
  return new ApolloServer<GraphQLContext>({
    typeDefs,
    resolvers,
    introspection: isDev,
    validationRules: [depthLimit(5)],
  });
}

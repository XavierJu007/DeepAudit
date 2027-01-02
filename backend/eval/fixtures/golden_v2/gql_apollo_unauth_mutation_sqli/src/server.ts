import { readFileSync } from "node:fs";
import { join } from "node:path";
import { ApolloServer } from "@apollo/server";
import { startStandaloneServer } from "@apollo/server/standalone";
import { resolvers } from "./resolvers";

const typeDefs = readFileSync(join(__dirname, "schema.graphql"), "utf-8");

export function createGraphQLServer(): ApolloServer {
  return new ApolloServer({
    typeDefs,
    resolvers,
  });
}

export async function startServer(): Promise<string> {
  const server = createGraphQLServer();
  const port = Number(process.env.PORT ?? "4000");
  const { url } = await startStandaloneServer(server, {
    listen: { port },
  });
  return url;
}

-- CreateTable
CREATE TABLE "Scan" (
    "id" TEXT NOT NULL,
    "rootUrl" TEXT NOT NULL,
    "includeSubs" BOOLEAN NOT NULL,
    "proofMethod" TEXT NOT NULL DEFAULT 'none',
    "profile" TEXT NOT NULL,
    "authMode" TEXT NOT NULL,
    "requestedBy" TEXT NOT NULL,
    "status" TEXT NOT NULL,
    "errorMessage" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "startedAt" TIMESTAMP(3),
    "finishedAt" TIMESTAMP(3),

    CONSTRAINT "Scan_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "Finding" (
    "id" TEXT NOT NULL,
    "scanId" TEXT NOT NULL,
    "title" TEXT NOT NULL,
    "description" TEXT NOT NULL,
    "risk" TEXT NOT NULL,
    "cvss" DOUBLE PRECISION NOT NULL,
    "endpoint" TEXT NOT NULL,
    "owasp" TEXT,
    "owaspApi" TEXT,
    "requestSnippet" TEXT NOT NULL,
    "responseSnippet" TEXT NOT NULL,
    "remediation" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "Finding_pkey" PRIMARY KEY ("id")
);

-- AddForeignKey
ALTER TABLE "Finding" ADD CONSTRAINT "Finding_scanId_fkey" FOREIGN KEY ("scanId") REFERENCES "Scan"("id") ON DELETE CASCADE ON UPDATE CASCADE;

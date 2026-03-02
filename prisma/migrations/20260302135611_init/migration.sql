-- CreateTable
CREATE TABLE "ScanSession" (
    "id" TEXT NOT NULL,
    "scanId" TEXT NOT NULL,
    "role" TEXT NOT NULL,
    "mode" TEXT NOT NULL,
    "token" TEXT,
    "cookie" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "ScanSession_pkey" PRIMARY KEY ("id")
);

-- AddForeignKey
ALTER TABLE "ScanSession" ADD CONSTRAINT "ScanSession_scanId_fkey" FOREIGN KEY ("scanId") REFERENCES "Scan"("id") ON DELETE CASCADE ON UPDATE CASCADE;

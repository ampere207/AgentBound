import {chromium} from "playwright";
const browser=await chromium.launch({executablePath:process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE});
try {
  const page=await browser.newPage();
  page.setDefaultTimeout(8000);
  await page.goto(process.argv[2]);
  await page.getByRole("button",{name:"Live operations"}).click();
  for(let i=0;i<2;i++){
    await page.getByLabel("Operator token").fill(process.env.TEST_OBSERVER);
    await page.getByRole("button",{name:"Connect",exact:true}).click();
    await page.getByText(/Live · observer/).waitFor();
    await page.getByLabel("Search live events").fill(process.argv[3]);
    await page.getByRole("button",{name:"Search ledger"}).click();
    await page.getByText("Historical results").waitFor();
    await page.locator("summary").filter({hasText:"approved"}).first().click();
    await page.getByText("Decision and review history").filter({visible:true}).first().click();
    await page.getByRole("status").filter({hasText:"confirmed"}).waitFor();
    await page.getByRole("button",{name:"Disconnect"}).click();
  }
  console.log("Live ledger and headless trace agree after reconnect");
} finally {await browser.close();}

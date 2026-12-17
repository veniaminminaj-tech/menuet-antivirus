#include <QApplication>
#include <QCloseEvent>
#include <QColor>
#include <QCoreApplication>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QProcess>
#include <QProgressBar>
#include <QPushButton>
#include <QSystemTrayIcon>
#include <QTableWidget>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QMainWindow>
#include <QWidget>
#include <QTabWidget>
#include <QElapsedTimer>
#include <QTimer>
#include <QStyle>
#include <QTableWidgetItem>
#include <QAction>
#include <QHash>
#include <QDesktopServices>
#include <QUrl>
#ifdef Q_OS_WIN
#define NOMINMAX
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#endif

class MainWindow final : public QMainWindow {
    QLineEdit *targetEdit{};
    QLabel *summary{};
    QLabel *etaLabel{};
    QLabel *stateLabel{};
    QProgressBar *progress{};
    QTableWidget *results{};
    QTableWidget *processTable{};
    QLineEdit *processSearch{};
    QTimer *processTimer{};
    QHash<quint32, quint64> previousCpu;
    quint64 previousSystemCpu{};
    QPushButton *fileButton{};
    QPushButton *folderButton{};
    QPushButton *processButton{};
    QPushButton *stopButton{};
    QLineEdit *canaryDirectory{};
    QLineEdit *canaryFile{};
    QLabel *canaryStatus{};
    QProcess *canaryProcess{};
    QProcess *scanProcess{};
    QSystemTrayIcon *tray{};
    QTimer *etaTimer{};
    QElapsedTimer scanClock;
    QByteArray outputBuffer;
    int latestScanned{};
    int latestTotal{};
    int latestSkipped{};
    QString currentScope;

    QString appFile(const QString &name) const {
        return QDir(QCoreApplication::applicationDirPath()).filePath(name);
    }
    QString enginePath() const {
        const QString besideApp = appFile("klewi-engine.exe");
        if (QFileInfo::exists(besideApp)) return besideApp;
        return qEnvironmentVariable("KLEWI_ENGINE");
    }
    QString canaryPath() const {
        const QString besideApp = appFile("klewi-canary.exe");
        if (QFileInfo::exists(besideApp)) return besideApp;
        return qEnvironmentVariable("KLEWI_CANARY");
    }
    QString formatDuration(double seconds) const {
        const int value = qMax(0, static_cast<int>(seconds));
        if (value < 60) return QString("%1 s").arg(value);
        return QString("%1 min %2 s").arg(value / 60).arg(value % 60);
    }
    void setScanButtons(bool enabled) {
        fileButton->setEnabled(enabled);
        folderButton->setEnabled(enabled);
        processButton->setEnabled(enabled);
        stopButton->setEnabled(!enabled);
    }
    void updateEta() {
        if (!scanProcess || scanProcess->state() == QProcess::NotRunning) return;
        if (latestTotal <= 0) {
            etaLabel->setText("Підрахунок об'єктів…");
            return;
        }
        const double elapsed = scanClock.elapsed() / 1000.0;
        const double rate = latestScanned > 0 ? latestScanned / qMax(0.1, elapsed) : 0.0;
        const int remaining = qMax(0, latestTotal - latestScanned);
        const QString eta = rate > 0.0 ? formatDuration(remaining / rate) : "обчислення…";
        etaLabel->setText(QString("Минуло %1 · залишилось ~%2 · %3 об'єктів/с")
            .arg(formatDuration(elapsed), eta, rate > 0.0 ? QString::number(rate, 'f', 1) : "—"));
    }
    void addFinding(const QJsonObject &item) {
        QStringList reasons;
        for (const QJsonValue &reason : item.value("reasons").toArray()) reasons << reason.toString();
        const int row = results->rowCount();
        results->insertRow(row);
        const QString status = item.value("status").toString();
        const QStringList cells{
            status, item.value("category").toString(),
            QString::number(item.value("score").toInt()) + "/100",
            item.value("path").toString(), item.value("sha256").toString(),
            reasons.join("; ")
        };
        for (int column = 0; column < cells.size(); ++column) {
            auto *cell = new QTableWidgetItem(cells[column]);
            if (column == 0 && (status == "DANGEROUS" || status == "THREAT_TEST"))
                cell->setForeground(QColor("#b42318"));
            else if (column == 0 && status == "SUSPICIOUS")
                cell->setForeground(QColor("#9a6700"));
            results->setItem(row, column, cell);
        }
    }
    void handleOutputLine(const QByteArray &line) {
        QJsonParseError error;
        const auto doc = QJsonDocument::fromJson(line, &error);
        if (error.error != QJsonParseError::NoError || !doc.isObject()) return;
        const QJsonObject object = doc.object();
        const QString type = object.value("type").toString();
        if (type == "progress") {
            latestScanned = object.value("scanned").toInt();
            latestTotal = object.value("total").toInt();
            latestSkipped = object.value("skipped").toInt();
            progress->setRange(0, qMax(1, latestTotal));
            progress->setValue(latestScanned);
            summary->setText(QString("%1 / %2 · пропущено %3")
                .arg(latestScanned).arg(latestTotal).arg(latestSkipped));
            updateEta();
            return;
        }
        if (type != "report") return;
        latestScanned = object.value("scanned").toInt();
        latestSkipped = object.value("skipped").toInt();
        const QJsonArray findings = object.value("findings").toArray();
        summary->setText(QString("Перевірено %1 · позначено %2 · пропущено %3")
            .arg(latestScanned).arg(object.value("flagged").toInt()).arg(latestSkipped));
        progress->setRange(0, 1);
        progress->setValue(1);
        etaLabel->setText("Завершено за " + formatDuration(scanClock.elapsed() / 1000.0));
        results->setRowCount(0);
        for (const QJsonValue &value : findings) addFinding(value.toObject());
    }
    void readScanOutput() {
        if (!scanProcess) return;
        outputBuffer += scanProcess->readAllStandardOutput();
        while (true) {
            const qsizetype newline = outputBuffer.indexOf('\n');
            if (newline < 0) break;
            const QByteArray line = outputBuffer.left(newline).trimmed();
            outputBuffer.remove(0, newline + 1);
            if (!line.isEmpty()) handleOutputLine(line);
        }
    }
    void finishScan(int exitCode, QProcess::ExitStatus exitStatus) {
        readScanOutput();
        if (!outputBuffer.trimmed().isEmpty()) handleOutputLine(outputBuffer.trimmed());
        outputBuffer.clear();
        etaTimer->stop();
        setScanButtons(true);
        stateLabel->setText("Готово");
        scanProcess->deleteLater();
        scanProcess = nullptr;
        if (exitStatus != QProcess::NormalExit || exitCode != 0) {
            stateLabel->setText("Помилка перевірки");
            QMessageBox::warning(this, "Klewi", "Не вдалося завершити перевірку. Перевір шлях і права доступу.");
        }
    }
    void startScan(const QStringList &arguments, const QString &scope) {
        const QString engine = enginePath();
        if (engine.isEmpty() || !QFileInfo::exists(engine)) {
            QMessageBox::critical(this, "Klewi", "Не знайдено klewi-engine.exe поруч із програмою.");
            return;
        }
        if (scanProcess) return;
        currentScope = scope;
        results->setRowCount(0);
        latestScanned = latestTotal = latestSkipped = 0;
        outputBuffer.clear();
        progress->setRange(0, 0);
        summary->setText("Підготовка…");
        etaLabel->setText("Оцінка часу з'явиться після підрахунку об'єктів.");
        stateLabel->setText("Перевірка: " + scope);
        setScanButtons(false);
        scanClock.start();
        scanProcess = new QProcess(this);
        connect(scanProcess, &QProcess::readyReadStandardOutput, this, [this] { readScanOutput(); });
        connect(scanProcess, &QProcess::readyReadStandardError, this, [this] {
            const QString error = QString::fromUtf8(scanProcess->readAllStandardError()).trimmed();
            if (!error.isEmpty()) stateLabel->setText(error);
        });
        connect(scanProcess, qOverload<int, QProcess::ExitStatus>(&QProcess::finished),
            this, [this](int code, QProcess::ExitStatus status) { finishScan(code, status); });
        scanProcess->start(engine, arguments);
        etaTimer->start(500);
    }
    void scanFile() {
        const QString selected = QFileDialog::getOpenFileName(this, "Вибрати файл");
        if (!selected.isEmpty()) {
            targetEdit->setText(selected);
            startScan({selected}, "файлу");
        }
    }
    void scanFolder() {
        const QString selected = QFileDialog::getExistingDirectory(this, "Вибрати папку");
        if (!selected.isEmpty()) {
            targetEdit->setText(selected);
            startScan({selected}, "папки");
        }
    }
    void scanProcesses() {
        startScan({"--processes"}, "процесів");
    }
    void stopScan() {
        if (scanProcess && scanProcess->state() != QProcess::NotRunning) {
            stateLabel->setText("Зупинка…");
            scanProcess->terminate();
            QTimer::singleShot(2000, this, [this] {
                if (scanProcess && scanProcess->state() != QProcess::NotRunning)
                    scanProcess->kill();
            });
        }
    }
    void createCanary() {
        const QString tool = canaryPath(), dir = canaryDirectory->text().trimmed();
        if (tool.isEmpty() || !QFileInfo::exists(tool) || dir.isEmpty()) {
            QMessageBox::warning(this, "Canary Wallet", "Вкажи папку та перевір наявність klewi-canary.exe.");
            return;
        }
        QProcess process;
        process.start(tool, {"create", dir});
        if (!process.waitForStarted(5000) || !process.waitForFinished(10000) || process.exitCode() != 0) {
            QMessageBox::warning(this, "Canary Wallet", QString::fromUtf8(process.readAllStandardError()));
            return;
        }
        canaryFile->setText(QDir(dir).filePath("wallet.dat"));
        canaryStatus->setText("Тестовий файл створено. Ключів і коштів немає.");
    }
    void startCanaryWatch() {
        const QString tool = canaryPath(), file = canaryFile->text().trimmed();
        if (tool.isEmpty() || !QFileInfo::exists(tool) || !QFileInfo::exists(file)) {
            QMessageBox::warning(this, "Canary Wallet", "Спочатку створи або вибери тестовий wallet.dat.");
            return;
        }
        if (canaryProcess && canaryProcess->state() != QProcess::NotRunning) return;
        canaryProcess = new QProcess(this);
        connect(canaryProcess, &QProcess::readyReadStandardOutput, this, [this] {
            const QString out = QString::fromUtf8(canaryProcess->readAllStandardOutput()).trimmed();
            if (out.contains("CANARY_TRIGGERED"))
                canaryStatus->setText("Спрацював маркер. Перевір klewi-canary-events.jsonl.");
            else if (out.contains("WATCHING"))
                canaryStatus->setText("Контроль змін і видалення. Просте читання не фіксується.");
        });
        connect(canaryProcess, &QProcess::readyReadStandardError, this, [this] {
            canaryStatus->setText(QString::fromUtf8(canaryProcess->readAllStandardError()).trimmed());
        });
        canaryProcess->start(tool, {"watch", file});
        if (!canaryProcess->waitForStarted(5000)) {
            canaryStatus->setText("Не вдалося запустити монітор.");
            return;
        }
        canaryStatus->setText("Запуск монітора…");
    }
    void stopCanaryWatch() {
        if (canaryProcess && canaryProcess->state() != QProcess::NotRunning) {
            canaryProcess->terminate();
            if (!canaryProcess->waitForFinished(2000)) canaryProcess->kill();
        }
        if (canaryStatus) canaryStatus->setText("Монітор зупинено.");
    }

    static quint64 fileTimeValue(const FILETIME &time) {
        ULARGE_INTEGER value{};
        value.LowPart = time.dwLowDateTime;
        value.HighPart = time.dwHighDateTime;
        return value.QuadPart;
    }
    void filterProcesses(const QString &query) {
        const QString needle = query.trimmed();
        for (int row = 0; row < processTable->rowCount(); ++row) {
            bool match = needle.isEmpty();
            for (int col = 0; col < processTable->columnCount() && !match; ++col) {
                const auto *cell = processTable->item(row, col);
                match = cell && cell->text().contains(needle, Qt::CaseInsensitive);
            }
            processTable->setRowHidden(row, !match);
        }
    }
    void refreshProcesses() {
#ifdef Q_OS_WIN
        FILETIME idle{}, kernel{}, user{};
        quint64 systemDelta = 0;
        if (GetSystemTimes(&idle, &kernel, &user)) {
            const quint64 current = fileTimeValue(kernel) + fileTimeValue(user);
            if (previousSystemCpu && current >= previousSystemCpu)
                systemDelta = current - previousSystemCpu;
            previousSystemCpu = current;
        }
        HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snapshot == INVALID_HANDLE_VALUE) {
            stateLabel->setText("Не вдалося отримати список процесів");
            return;
        }
        processTable->setSortingEnabled(false);
        processTable->setRowCount(0);
        PROCESSENTRY32W entry{};
        entry.dwSize = sizeof(entry);
        const DWORD ownPid = GetCurrentProcessId();
        if (Process32FirstW(snapshot, &entry)) {
            do {
                const DWORD pid = entry.th32ProcessID;
                const QString name = QString::fromWCharArray(entry.szExeFile);
                QString path = "Недоступний";
                QString memory = "—";
                QString cpu = "—";
                HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, FALSE, pid);
                if (process) {
                    wchar_t imagePath[32768]{};
                    DWORD pathLength = static_cast<DWORD>(sizeof(imagePath) / sizeof(imagePath[0]));
                    if (QueryFullProcessImageNameW(process, 0, imagePath, &pathLength))
                        path = QString::fromWCharArray(imagePath, static_cast<int>(pathLength));
                    PROCESS_MEMORY_COUNTERS_EX counters{};
                    counters.cb = sizeof(counters);
                    if (GetProcessMemoryInfo(process, reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&counters), sizeof(counters)))
                        memory = QString::number(counters.WorkingSetSize / (1024.0 * 1024.0), 'f', 1) + " MB";
                    FILETIME created{}, exited{}, processKernel{}, processUser{};
                    if (GetProcessTimes(process, &created, &exited, &processKernel, &processUser)) {
                        const quint64 current = fileTimeValue(processKernel) + fileTimeValue(processUser);
                        const quint64 old = previousCpu.value(pid, 0);
                        if (old && systemDelta && current >= old) {
                            SYSTEM_INFO info{};
                            GetSystemInfo(&info);
                            const double percent = (current - old) * qMax(1u, info.dwNumberOfProcessors) * 100.0 / systemDelta;
                            cpu = QString::number(percent, 'f', 1) + "%";
                        } else if (old) cpu = "0.0%";
                        previousCpu.insert(pid, current);
                    }
                    CloseHandle(process);
                }
                const int row = processTable->rowCount();
                processTable->insertRow(row);
                const QStringList values{name, QString::number(pid), cpu, memory, path};
                for (int col = 0; col < values.size(); ++col) {
                    auto *cell = new QTableWidgetItem(values[col]);
                    if (col == 1) cell->setData(Qt::UserRole, QVariant::fromValue<qulonglong>(static_cast<qulonglong>(pid)));
                    processTable->setItem(row, col, cell);
                }
            } while (Process32NextW(snapshot, &entry));
        }
        CloseHandle(snapshot);
        processTable->setSortingEnabled(true);
        filterProcesses(processSearch->text());
        stateLabel->setText(QString("Процесів у списку: %1").arg(processTable->rowCount()));
#else
        stateLabel->setText("Диспетчер процесів доступний лише у Windows");
#endif
    }
    void endSelectedProcess() {
#ifdef Q_OS_WIN
        const int row = processTable->currentRow();
        if (row < 0 || !processTable->item(row, 1)) {
            QMessageBox::information(this, "Диспетчер завдань", "Вибери процес у списку.");
            return;
        }
        const DWORD pid = processTable->item(row, 1)->data(Qt::UserRole).toUInt();
        const QString name = processTable->item(row, 0)->text();
        const QString protectedNames[] = {
            "System", "System Idle Process", "Registry", "smss.exe", "csrss.exe",
            "wininit.exe", "services.exe", "lsass.exe", "winlogon.exe",
            "svchost.exe", "fontdrvhost.exe", "dwm.exe"
        };
        if (pid == 0 || pid == 4 || pid == GetCurrentProcessId()) {
            QMessageBox::warning(this, "Завершення процесу", "Цей системний процес або сам Klewi не можна завершити звідси.");
            return;
        }
        for (const QString &protectedName : protectedNames) {
            if (name.compare(protectedName, Qt::CaseInsensitive) == 0) {
                QMessageBox::warning(this, "Завершення процесу", "Завершення цього системного процесу заблоковано.");
                return;
            }
        }
        const auto answer = QMessageBox::question(this, "Завершити процес",
            QString("Завершити %1 (PID %2)? Незбережені дані програми можуть бути втрачені.")
                .arg(name).arg(pid),
            QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
        if (answer != QMessageBox::Yes) return;
        HANDLE process = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
        if (!process) {
            QMessageBox::warning(this, "Завершення процесу",
                "Windows не надала доступ. Можливо, потрібні права адміністратора або процес уже завершився.");
            return;
        }
        const BOOL terminated = TerminateProcess(process, 1);
        CloseHandle(process);
        if (!terminated)
            QMessageBox::warning(this, "Завершення процесу", "Windows не змогла завершити процес.");
        else
            refreshProcesses();
#else
        QMessageBox::information(this, "Диспетчер завдань", "Ця функція доступна лише у Windows.");
#endif
    }

    void setupTray() {
        tray = new QSystemTrayIcon(this);
        tray->setIcon(style()->standardIcon(QStyle::SP_ComputerIcon));
        tray->setToolTip("Klewi Antivirus");
        auto *menu = new QMenu(this);
        auto *openAction = menu->addAction("Відкрити Klewi");
        connect(openAction, &QAction::triggered, this, [this] {
            showNormal(); raise(); activateWindow();
        });
        tray->setContextMenu(menu);
        connect(tray, &QSystemTrayIcon::activated, this,
            [this](QSystemTrayIcon::ActivationReason reason) {
                if (reason == QSystemTrayIcon::Trigger || reason == QSystemTrayIcon::DoubleClick) {
                    showNormal(); raise(); activateWindow();
                }
            });
        tray->show();
    }
protected:
    void closeEvent(QCloseEvent *event) override {
        if (tray && QSystemTrayIcon::isSystemTrayAvailable() && tray->isVisible()) {
            hide();
            event->ignore();
            return;
        }
        event->ignore();
        QMessageBox::information(this, "Klewi",
            "Системний трей недоступний. Програма залишиться відкритою.");
    }
public:
    MainWindow() {
        setWindowTitle("Klewi Antivirus");
        resize(1180, 720);
        auto *central = new QWidget(this);
        auto *layout = new QVBoxLayout(central);
        layout->setContentsMargins(16, 14, 16, 14);
        layout->setSpacing(10);

        auto *top = new QHBoxLayout();
        auto *heading = new QLabel("Klewi");
        QFont headingFont = heading->font();
        headingFont.setPointSize(18);
        headingFont.setBold(true);
        heading->setFont(headingFont);
        auto *version = new QLabel("ANTIVIRUS  /  WINDOWS");
        version->setStyleSheet("color:#87909b;font-size:10px;letter-spacing:1px;");
        top->addWidget(heading);
        top->addSpacing(8);
        top->addWidget(version);
        top->addStretch(1);
        stateLabel = new QLabel("Готово");
        top->addWidget(stateLabel);

        auto *tabs = new QTabWidget(this);
        auto *scanTab = new QWidget();
        auto *scanLayout = new QVBoxLayout(scanTab);
        scanLayout->setContentsMargins(10, 12, 10, 10);
        auto *modeRow = new QHBoxLayout();
        fileButton = new QPushButton("Перевірити файл");
        folderButton = new QPushButton("Перевірити папку");
        processButton = new QPushButton("Перевірити процеси");
        stopButton = new QPushButton("Зупинити");
        stopButton->setEnabled(false);
        connect(fileButton, &QPushButton::clicked, this, [this] { scanFile(); });
        connect(folderButton, &QPushButton::clicked, this, [this] { scanFolder(); });
        connect(processButton, &QPushButton::clicked, this, [this] { scanProcesses(); });
        connect(stopButton, &QPushButton::clicked, this, [this] { stopScan(); });
        modeRow->addWidget(fileButton);
        modeRow->addWidget(folderButton);
        modeRow->addWidget(processButton);
        modeRow->addStretch(1);
        modeRow->addWidget(stopButton);

        targetEdit = new QLineEdit();
        targetEdit->setReadOnly(true);
        targetEdit->setPlaceholderText("Вибраний шлях до файлу або папки");
        summary = new QLabel("Перевірка ще не запускалась.");
        progress = new QProgressBar();
        progress->setTextVisible(false);
        progress->setFixedHeight(5);
        etaLabel = new QLabel("Орієнтовний час буде показано під час перевірки.");
        results = new QTableWidget(0, 6);
        results->setHorizontalHeaderLabels({"Статус", "Категорія", "Ризик", "Файл / процес", "SHA-256", "Причина"});
        results->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
        results->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
        results->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
        results->horizontalHeader()->setSectionResizeMode(3, QHeaderView::Stretch);
        results->horizontalHeader()->setSectionResizeMode(4, QHeaderView::ResizeToContents);
        results->horizontalHeader()->setSectionResizeMode(5, QHeaderView::Stretch);
        results->setSelectionBehavior(QAbstractItemView::SelectRows);
        results->setEditTriggers(QAbstractItemView::NoEditTriggers);
        results->setAlternatingRowColors(true);
        results->verticalHeader()->setVisible(false);
        scanLayout->addLayout(modeRow);
        scanLayout->addWidget(targetEdit);
        scanLayout->addWidget(summary);
        scanLayout->addWidget(progress);
        scanLayout->addWidget(etaLabel);
        scanLayout->addWidget(results, 1);
        tabs->addTab(scanTab, "Перевірка");

        auto *processTab = new QWidget();
        auto *processLayout = new QVBoxLayout(processTab);
        auto *processToolbar = new QHBoxLayout();
        processSearch = new QLineEdit();
        processSearch->setPlaceholderText("Пошук за назвою, PID або шляхом…");
        auto *refreshButton = new QPushButton("Оновити");
        auto *endButton = new QPushButton("Завершити процес");
        processToolbar->addWidget(processSearch, 1);
        processToolbar->addWidget(refreshButton);
        processToolbar->addWidget(endButton);
        processTable = new QTableWidget(0, 5);
        processTable->setHorizontalHeaderLabels({"Процес", "PID", "CPU", "Пам'ять", "Шлях до файлу"});
        processTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
        processTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
        processTable->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
        processTable->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
        processTable->horizontalHeader()->setSectionResizeMode(4, QHeaderView::Stretch);
        processTable->setSelectionBehavior(QAbstractItemView::SelectRows);
        processTable->setSelectionMode(QAbstractItemView::SingleSelection);
        processTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
        processTable->setAlternatingRowColors(true);
        processTable->verticalHeader()->setVisible(false);
        processTable->setSortingEnabled(true);
        connect(refreshButton, &QPushButton::clicked, this, [this] { refreshProcesses(); });
        connect(endButton, &QPushButton::clicked, this, [this] { endSelectedProcess(); });
        connect(processSearch, &QLineEdit::textChanged, this, [this](const QString &text) { filterProcesses(text); });
        connect(processTable, &QTableWidget::cellDoubleClicked, this, [this](int row, int) {
            const QString path = processTable->item(row, 4)->text();
            if (QFileInfo::exists(path))
                QDesktopServices::openUrl(QUrl::fromLocalFile(QFileInfo(path).absolutePath()));
        });
        processLayout->addLayout(processToolbar);
        processLayout->addWidget(processTable, 1);
        auto *processNote = new QLabel("CPU та пам'ять оновлюються автоматично. Подвійне натискання відкриває папку виконуваного файлу. Доступ до системних процесів обмежено Windows.");
        processNote->setWordWrap(true);
        processLayout->addWidget(processNote);
        tabs->addTab(processTab, "Диспетчер завдань");

        auto *canaryTab = new QWidget();
        auto *canaryLayout = new QVBoxLayout(canaryTab);
        auto *info = new QLabel("Тестовий wallet.dat без ключів і коштів. Монітор фіксує зміну або видалення, але не звичайне читання.");
        info->setWordWrap(true);
        canaryDirectory = new QLineEdit();
        canaryDirectory->setPlaceholderText("Папка для тестового файлу");
        auto *choose = new QPushButton("Огляд");
        connect(choose, &QPushButton::clicked, this, [this] {
            const QString dir = QFileDialog::getExistingDirectory(this, "Вибрати папку");
            if (!dir.isEmpty()) canaryDirectory->setText(dir);
        });
        auto *dirRow = new QHBoxLayout();
        dirRow->addWidget(canaryDirectory, 1);
        dirRow->addWidget(choose);
        auto *create = new QPushButton("Створити тестовий wallet.dat");
        connect(create, &QPushButton::clicked, this, [this] { createCanary(); });
        canaryFile = new QLineEdit();
        canaryFile->setPlaceholderText("Шлях до тестового wallet.dat");
        auto *watch = new QPushButton("Стежити");
        auto *stopWatch = new QPushButton("Зупинити");
        connect(watch, &QPushButton::clicked, this, [this] { startCanaryWatch(); });
        connect(stopWatch, &QPushButton::clicked, this, [this] { stopCanaryWatch(); });
        auto *watchRow = new QHBoxLayout();
        watchRow->addWidget(watch);
        watchRow->addWidget(stopWatch);
        canaryStatus = new QLabel("Монітор не запущено.");
        canaryStatus->setWordWrap(true);
        canaryLayout->addWidget(info);
        canaryLayout->addLayout(dirRow);
        canaryLayout->addWidget(create);
        canaryLayout->addWidget(canaryFile);
        canaryLayout->addLayout(watchRow);
        canaryLayout->addWidget(canaryStatus);
        canaryLayout->addStretch(1);
        tabs->addTab(canaryTab, "Canary");

        layout->addLayout(top);
        layout->addWidget(tabs, 1);
        setCentralWidget(central);
        processTimer = new QTimer(this);
        processTimer->setInterval(2000);
        connect(processTimer, &QTimer::timeout, this, [this] { refreshProcesses(); });
        processTimer->start();
        QTimer::singleShot(0, this, [this] { refreshProcesses(); });
        etaTimer = new QTimer(this);
        connect(etaTimer, &QTimer::timeout, this, [this] { updateEta(); });
        setupTray();

        setStyleSheet(
            "QMainWindow,QWidget{background:#171a1f;color:#e3e6ea;}"
            "QLineEdit,QTableWidget{background:#1e232a;border:1px solid #343b45;padding:6px;}"
            "QPushButton{background:#292f38;border:1px solid #3a424d;border-radius:3px;padding:8px 12px;color:#e3e6ea;}"
            "QPushButton:hover{background:#343c47;}"
            "QPushButton:disabled{color:#707984;background:#242930;}"
            "QHeaderView::section{background:#252b33;padding:7px;border:0;color:#aeb6c0;}"
            "QTableWidget{gridline-color:#303741;alternate-background-color:#20262e;}"
            "QTabWidget::pane{border:1px solid #343b45;}"
            "QTabBar::tab{background:#222830;padding:8px 14px;margin-right:2px;}"
            "QTabBar::tab:selected{background:#343c47;}"
            "QProgressBar{background:#282e36;border:0;}"
            "QProgressBar::chunk{background:#8ca6bd;}"
        );
    }
    ~MainWindow() override { stopCanaryWatch(); }
};

int main(int argc, char *argv[]) {
    QApplication app(argc, argv);
    QApplication::setQuitOnLastWindowClosed(false);
    MainWindow window;
    window.show();
    return app.exec();
}
